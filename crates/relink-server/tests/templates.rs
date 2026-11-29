//! Link templates end to end: templates written and checked through the
//! API, links made from them with their parameters validated at create,
//! UTM parameters on every URL and in the redirect, defaults, roles,
//! workspace isolation, the audit log, the per-workspace limit, and bulk
//! imports in CSV and NDJSON naming templates.

mod common;

use common::{Harness, admin_url};
use relink_server::auth::{Scopes, generate_key, hash_key};
use relink_server::jobs::JobWorker;
use relink_server::store::NewApiKey;
use reqwest::Method;
use serde_json::{Value, json};

macro_rules! harness {
    ($($extra:expr),*) => {{
        let Some(admin) = admin_url() else { return };
        Harness::start(&admin, &[
            ("RELINK_JOBS_ENABLED", "false"),
            $($extra),*
        ]).await
    }};
}

fn newsletter() -> Value {
    json!({
        "name": "newsletter",
        "description": "The weekly newsletter",
        "parameters": [
            {"name": "campaign"},
            {"name": "variant", "required": false, "values": ["a", "b"]},
            {"name": "channel", "required": false, "default": "email", "max_length": 20}
        ],
        "utm": {
            "source": "newsletter",
            "medium": "{channel}",
            "campaign": "{campaign}",
            "content": "{campaign}-{variant}"
        },
        "query": {"ref": "nl"},
        "lowercase": true,
        "defaults": {"redirect_type": 301, "conversion_window_days": 30}
    })
}

async fn post(h: &Harness, key: &str, path: &str, body: Value) -> (u16, Value) {
    h.api(Method::POST, path, key, Some(body)).await
}

fn message(v: &Value) -> &str {
    v["error"]["message"].as_str().unwrap_or("")
}

#[tokio::test]
async fn templates_are_written_checked_and_read() {
    let mut h = harness!();
    let resp = h
        .http
        .post(format!("{}/v1/templates", h.base))
        .bearer_auth(&h.alice)
        .header("content-type", "application/json")
        .body(newsletter().to_string())
        .send()
        .await
        .unwrap();
    assert_eq!(resp.status(), 201);
    assert_eq!(resp.headers()["location"], "/v1/templates/newsletter");
    let t: Value = serde_json::from_str(&resp.text().await.unwrap()).unwrap();
    assert_eq!(t["name"], "newsletter");
    assert_eq!(t["created_by"], "alice");
    assert_eq!(t["overwrite"], true, "the default");
    assert_eq!(
        t["parameters"][0],
        json!({"name": "campaign", "required": true, "max_length": 100})
    );
    assert_eq!(t["utm"]["medium"], "{channel}");
    assert!(t["utm"].get("term").is_none());

    let (status, err) = post(&h, &h.alice, "/v1/templates", newsletter()).await;
    assert_eq!(status, 409, "{err}");
    assert_eq!(err["error"]["code"], "already_exists");

    // Refused templates name the field at fault.
    let bad = |edit: &dyn Fn(&mut Value)| {
        let mut t = newsletter();
        t["name"] = json!("other");
        edit(&mut t);
        t
    };
    for (body, want) in [
        (bad(&|t| t["name"] = json!("Not OK")), "name:"),
        (
            bad(&|t| t["utm"]["term"] = json!("{nope}")),
            "utm.term: {nope} is not a declared",
        ),
        (
            bad(&|t| t["parameters"][0]["default"] = json!("x")),
            "parameters[0].default",
        ),
        (
            bad(&|t| t["parameters"][1]["values"] = json!(["A"])),
            "parameters[1].values[0]",
        ),
        (bad(&|t| t["query"]["utm_id"] = json!("1")), "query.utm_id"),
        (
            bad(&|t| t["parameters"][2]["name"] = json!("unused")),
            "utm.medium: {channel} is not a declared",
        ),
        (
            bad(&|t| t["defaults"]["redirect_type"] = json!(303)),
            "defaults.redirect_type",
        ),
        (
            bad(&|t| t["description"] = json!("x".repeat(201))),
            "description",
        ),
    ] {
        let (status, err) = post(&h, &h.alice, "/v1/templates", body).await;
        assert_eq!(status, 400, "{want}: {err}");
        assert!(message(&err).contains(want), "{err} lacks {want:?}");
    }
    let (status, err) = post(
        &h,
        &h.alice,
        "/v1/templates",
        json!({"name": "x", "colour": 1}),
    )
    .await;
    assert_eq!(status, 400, "{err}");

    // Read, list and change.
    let (status, got) = h
        .api(Method::GET, "/v1/templates/newsletter", &h.alice, None)
        .await;
    assert_eq!(status, 200);
    assert_eq!(got, t);
    post(&h, &h.alice, "/v1/templates", json!({"name": "blank"})).await;
    let (_, list) = h.api(Method::GET, "/v1/templates", &h.alice, None).await;
    let names: Vec<&str> = list["templates"]
        .as_array()
        .unwrap()
        .iter()
        .map(|t| t["name"].as_str().unwrap())
        .collect();
    assert_eq!(names, ["blank", "newsletter"]);
    let (status, changed) = h
        .api(
            Method::PATCH,
            "/v1/templates/newsletter",
            &h.alice,
            Some(json!({"description": "Weekly", "overwrite": false})),
        )
        .await;
    assert_eq!(status, 200, "{changed}");
    assert_eq!(changed["description"], "Weekly");
    assert_eq!(changed["overwrite"], false);
    assert_eq!(changed["utm"], t["utm"], "absent fields are kept");
    // A change that leaves the template inconsistent is refused whole.
    let (status, err) = h
        .api(
            Method::PATCH,
            "/v1/templates/newsletter",
            &h.alice,
            Some(json!({"utm": {}, "description": "lost"})),
        )
        .await;
    assert_eq!(status, 400, "{err}");
    assert!(message(&err).contains("campaign is not used"), "{err}");
    let (_, still) = h
        .api(Method::GET, "/v1/templates/newsletter", &h.alice, None)
        .await;
    assert_eq!(still["description"], "Weekly");
    for method in [Method::GET, Method::PATCH, Method::DELETE] {
        let body = (method == Method::PATCH).then(|| json!({}));
        let (status, err) = h.api(method, "/v1/templates/nope", &h.alice, body).await;
        assert_eq!(status, 404, "{err}");
        assert!(message(&err).contains("no template named \"nope\""));
    }

    // The audit log has every change, with the template's state.
    let workspace = h.store.personal_workspace("alice").await.unwrap();
    let (status, _) = h
        .api(Method::DELETE, "/v1/templates/blank", &h.alice, None)
        .await;
    assert_eq!(status, 204);
    let rows: Vec<(String, Option<Value>, Option<Value>)> = sqlx::query_as(
        "SELECT action, before, after FROM audit_log \
          WHERE workspace_id = $1 AND action LIKE 'template.%' ORDER BY seq",
    )
    .bind(workspace)
    .fetch_all(h.store.pool())
    .await
    .unwrap();
    let actions: Vec<&str> = rows.iter().map(|r| r.0.as_str()).collect();
    assert_eq!(
        actions,
        [
            "template.create",
            "template.create",
            "template.update",
            "template.delete"
        ]
    );
    assert_eq!(
        rows[0].2.as_ref().unwrap()["spec"]["utm"]["source"],
        "newsletter"
    );
    assert_eq!(rows[2].1.as_ref().unwrap()["spec"]["overwrite"], true);
    assert_eq!(rows[2].2.as_ref().unwrap()["spec"]["overwrite"], false);
    assert_eq!(rows[3].1.as_ref().unwrap()["name"], "blank");
    h.shutdown().await;
}

#[tokio::test]
async fn links_are_made_from_templates_with_their_parameters_checked() {
    let mut h = harness!();
    let (status, t) = post(&h, &h.alice, "/v1/templates", newsletter()).await;
    assert_eq!(status, 201, "{t}");

    // Parameters are validated at create; nothing is made when they fail.
    for (params, want) in [
        (json!({}), "params.campaign: required by the template"),
        (
            json!({"campaign": "x", "colour": "red"}),
            "params.colour: not a parameter",
        ),
        (
            json!({"campaign": "x", "variant": "c"}),
            "params.variant: must be one of a, b",
        ),
        (
            json!({"campaign": "x", "channel": "c".repeat(21)}),
            "params.channel: must be at most 20",
        ),
        (
            json!({"campaign": "   "}),
            "params.campaign: must not be empty",
        ),
    ] {
        let (status, err) = post(
            &h,
            &h.alice,
            "/v1/links",
            json!({"url": "https://example.com/sale", "template": "newsletter", "params": params}),
        )
        .await;
        assert_eq!(status, 400, "{want}: {err}");
        assert_eq!(err["error"]["code"], "invalid_argument");
        assert!(message(&err).starts_with(want), "{err} lacks {want:?}");
    }
    let (status, err) = post(
        &h,
        &h.alice,
        "/v1/links",
        json!({"url": "https://example.com/", "template": "missing"}),
    )
    .await;
    assert_eq!(status, 400, "{err}");
    assert!(message(&err).contains("no template named \"missing\""));
    let (status, err) = post(
        &h,
        &h.alice,
        "/v1/links",
        json!({"url": "https://example.com/", "params": {"campaign": "x"}}),
    )
    .await;
    assert_eq!(status, 400, "{err}");
    assert!(message(&err).contains("params: given without a template"));
    let n: i64 = sqlx::query_scalar("SELECT count(*) FROM links")
        .fetch_one(h.store.pool())
        .await
        .unwrap();
    assert_eq!(n, 0);

    // Every URL gets the parameters; lower-cased values, the default for a
    // parameter not given, and no utm_content without its variant.
    let q = "utm_source=newsletter&utm_medium=email&utm_campaign=black+friday&ref=nl";
    let link = h
        .create(json!({
            "alias": "bf-sale",
            "destinations": [
                {"url": "https://example.com/a?x=1#top", "weight": 1},
                {"url": "https://example.com/b", "weight": 1}
            ],
            "rules": [{"if": {"country": ["DE"]}, "url": "https://example.de/"}],
            "fallback_url": "https://example.com/elsewhere",
            "template": "newsletter",
            "params": {"campaign": "Black Friday"}
        }))
        .await;
    assert_eq!(
        link["destinations"][0]["url"],
        format!("https://example.com/a?x=1&{q}#top")
    );
    assert_eq!(
        link["destinations"][1]["url"],
        format!("https://example.com/b?{q}")
    );
    assert_eq!(link["rules"][0]["url"], format!("https://example.de/?{q}"));
    assert_eq!(
        link["fallback_url"],
        format!("https://example.com/elsewhere?{q}")
    );
    // The template's defaults.
    assert_eq!(link["redirect_type"], 301);
    assert_eq!(link["conversion_window_days"], 30);
    let resp = h.visit("bf-sale", &[]).await;
    assert_eq!(resp.status(), 301);
    let to = resp.headers()["location"].to_str().unwrap();
    assert!(to.contains("utm_campaign=black+friday"), "{to}");
    assert!(
        to.contains("rl_cid="),
        "conversion tracking from the default: {to}"
    );

    // The request's own fields win over the defaults, and a given variant
    // fills utm_content.
    let link = h
        .create(json!({
            "url": "https://example.com/c?utm_source=partner",
            "redirect_type": 302,
            "template": "newsletter",
            "params": {"campaign": "bf", "variant": "B", "channel": "social"}
        }))
        .await;
    assert_eq!(link["redirect_type"], 302);
    assert_eq!(
        link["destinations"][0]["url"],
        "https://example.com/c?utm_source=newsletter&utm_medium=social&utm_campaign=bf&utm_content=bf-b&ref=nl",
        "overwrite replaces the URL's utm_source"
    );
    // With overwrite off, a URL's own parameters are kept.
    let (status, _) = h
        .api(
            Method::PATCH,
            "/v1/templates/newsletter",
            &h.alice,
            Some(json!({"overwrite": false})),
        )
        .await;
    assert_eq!(status, 200);
    let link = h
        .create(json!({
            "url": "https://example.com/c?utm_source=partner",
            "template": "newsletter",
            "params": {"campaign": "bf"}
        }))
        .await;
    assert_eq!(
        link["destinations"][0]["url"],
        "https://example.com/c?utm_source=partner&utm_medium=email&utm_campaign=bf&ref=nl"
    );

    // A template that makes a URL the API refuses fails like that URL.
    post(
        &h,
        &h.alice,
        "/v1/templates",
        json!({"name": "long", "parameters": [{"name": "x", "max_length": 256}],
               "query": {"a": "{x}{x}", "b": "{x}{x}", "c": "{x}{x}", "d": "{x}{x}", "e": "{x}{x}"}}),
    )
    .await;
    let (status, err) = post(
        &h,
        &h.alice,
        "/v1/links",
        json!({"url": "https://example.com/", "template": "long", "params": {"x": "y".repeat(256)}}),
    )
    .await;
    assert_eq!(status, 400, "{err}");
    assert!(message(&err).contains("url"), "{err}");

    // Changing or deleting the template leaves its links as they were.
    let (status, _) = h
        .api(Method::DELETE, "/v1/templates/newsletter", &h.alice, None)
        .await;
    assert_eq!(status, 204);
    let (_, bf) = h
        .api(Method::GET, "/v1/links/bf-sale", &h.alice, None)
        .await;
    assert_eq!(
        bf["destinations"][1]["url"],
        format!("https://example.com/b?{q}")
    );
    h.shutdown().await;
}

#[tokio::test]
async fn templates_follow_roles_workspaces_and_limits() {
    let mut h = harness!();
    let (status, _) = post(&h, &h.alice, "/v1/templates", newsletter()).await;
    assert_eq!(status, 201);

    // An editor uses and reads templates but does not write them.
    let workspace = h.store.personal_workspace("alice").await.unwrap();
    sqlx::query(
        "INSERT INTO workspace_members (workspace_id, member, role) VALUES ($1, 'carol', 'editor')",
    )
    .bind(workspace)
    .execute(h.store.pool())
    .await
    .unwrap();
    let carol = generate_key();
    h.store
        .create_api_key(&NewApiKey {
            owner: "carol",
            name: "test",
            hash: hash_key(&carol),
            workspace_id: Some(workspace),
            scopes: Scopes::ALL,
            lifetime: None,
        })
        .await
        .unwrap();
    let (status, list) = h.api(Method::GET, "/v1/templates", &carol, None).await;
    assert_eq!(status, 200);
    assert_eq!(list["templates"].as_array().unwrap().len(), 1);
    let (status, link) = post(
        &h,
        &carol,
        "/v1/links",
        json!({"url": "https://example.com/", "template": "newsletter", "params": {"campaign": "x"}}),
    )
    .await;
    assert_eq!(status, 201, "{link}");
    for (method, path, body) in [
        (Method::POST, "/v1/templates", Some(json!({"name": "mine"}))),
        (Method::PATCH, "/v1/templates/newsletter", Some(json!({}))),
        (Method::DELETE, "/v1/templates/newsletter", None),
    ] {
        let (status, err) = h.api(method, path, &carol, body).await;
        assert_eq!(status, 403, "{path}: {err}");
        assert!(message(&err).contains("admin or owner"), "{err}");
    }

    // Another workspace neither sees nor uses Alice's templates, and can
    // have its own of the same name.
    let (_, list) = h.api(Method::GET, "/v1/templates", &h.bob, None).await;
    assert_eq!(list["templates"], json!([]));
    let (status, _) = h
        .api(Method::GET, "/v1/templates/newsletter", &h.bob, None)
        .await;
    assert_eq!(status, 404);
    let (status, err) = post(
        &h,
        &h.bob,
        "/v1/links",
        json!({"url": "https://example.com/", "template": "newsletter", "params": {"campaign": "x"}}),
    )
    .await;
    assert_eq!(status, 400, "{err}");
    let (status, _) = post(&h, &h.bob, "/v1/templates", newsletter()).await;
    assert_eq!(status, 201);

    // At most 100 per workspace.
    sqlx::query(
        "INSERT INTO link_templates (workspace_id, name, spec, created_by) \
         SELECT $1, 't' || i, '{}', 'alice' FROM generate_series(1, 99) AS i",
    )
    .bind(workspace)
    .execute(h.store.pool())
    .await
    .unwrap();
    let (status, err) = post(&h, &h.alice, "/v1/templates", json!({"name": "one-more"})).await;
    assert_eq!(status, 409, "{err}");
    assert_eq!(err["error"]["code"], "failed_precondition");
    let (status, _) = post(&h, &h.bob, "/v1/templates", json!({"name": "one-more"})).await;
    assert_eq!(status, 201, "the limit is per workspace");
    h.shutdown().await;
}

async fn import(h: &Harness, content_type: &str, body: &str) -> Value {
    let resp = h
        .http
        .post(format!("{}/v1/jobs/import", h.base))
        .bearer_auth(&h.alice)
        .header("content-type", content_type)
        .body(body.to_owned())
        .send()
        .await
        .unwrap();
    assert_eq!(resp.status(), 202);
    let job: Value = serde_json::from_str(&resp.text().await.unwrap()).unwrap();
    let worker = JobWorker::new(h.app().clone());
    while worker.round().await {}
    let (_, job) = h
        .api(
            Method::GET,
            &format!("/v1/jobs/{}", job["id"]),
            &h.alice,
            None,
        )
        .await;
    assert_eq!(job["state"], "succeeded", "{job}");
    job
}

#[tokio::test]
async fn imports_make_links_from_templates() {
    let mut h = harness!();
    let (status, _) = post(&h, &h.alice, "/v1/templates", newsletter()).await;
    assert_eq!(status, 201);

    let csv = "code,url,template,param.campaign,param.variant\n\
               row1,https://example.com/1,newsletter,Spring,a\n\
               row2,https://example.com/2,newsletter,,\n\
               row3,https://example.com/3,,x,\n\
               row4,https://example.com/4,missing,x,\n\
               row5,https://example.com/5,newsletter,x,z\n\
               row6,https://example.com/6,,,\n";
    let job = import(&h, "text/csv", csv).await;
    assert_eq!(job["succeeded"], 2, "{job}");
    let errors = job["errors"].as_array().unwrap();
    let got: Vec<(i64, &str)> = errors
        .iter()
        .map(|e| (e["row"].as_i64().unwrap(), e["message"].as_str().unwrap()))
        .collect();
    assert_eq!(got.len(), 4, "{job}");
    assert_eq!(got[0].0, 2);
    assert!(got[0].1.starts_with("params.campaign: required"), "{got:?}");
    assert_eq!(got[1].0, 3);
    assert!(
        got[1].1.contains("params: given without a template"),
        "{got:?}"
    );
    assert_eq!(got[2].0, 4);
    assert!(
        got[2].1.contains("no template named \"missing\""),
        "{got:?}"
    );
    let (_, c1) = h.api(Method::GET, "/v1/links/row1", &h.alice, None).await;
    assert_eq!(
        c1["destinations"][0]["url"],
        "https://example.com/1?utm_source=newsletter&utm_medium=email&utm_campaign=spring&utm_content=spring-a&ref=nl"
    );
    assert_eq!(c1["redirect_type"], 301);
    assert_eq!(got[3].0, 5);
    assert!(
        got[3].1.contains("params.variant: must be one of a, b"),
        "{got:?}"
    );
    // Row 5 named a variant outside the list.
    let (status, _) = h.api(Method::GET, "/v1/links/row5", &h.alice, None).await;
    assert_eq!(status, 404);

    let ndjson = concat!(
        r#"{"alias":"nd1","url":"https://example.com/n1","template":"newsletter","params":{"campaign":"q4"}}"#,
        "\n",
        r#"{"alias":"nd2","url":"https://example.com/n2","template":"newsletter","params":{"campaign":"q4","nope":"1"}}"#,
        "\n"
    );
    let job = import(&h, "application/x-ndjson", ndjson).await;
    assert_eq!(job["succeeded"], 1, "{job}");
    assert!(
        job["errors"][0]["message"]
            .as_str()
            .unwrap()
            .starts_with("params.nope: not a parameter")
    );
    let (_, n1) = h.api(Method::GET, "/v1/links/nd1", &h.alice, None).await;
    assert!(
        n1["destinations"][0]["url"]
            .as_str()
            .unwrap()
            .contains("utm_campaign=q4")
    );

    // A parameter column with a name no parameter can have refuses the file.
    let resp = h
        .http
        .post(format!("{}/v1/jobs/import", h.base))
        .bearer_auth(&h.alice)
        .header("content-type", "text/csv")
        .body("url,param.Bad\nhttps://example.com/,x\n")
        .send()
        .await
        .unwrap();
    assert_eq!(resp.status(), 400);
    h.shutdown().await;
}
