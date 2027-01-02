"""The generated models against JSON shaped as the server writes it.

Run from sdk/python: python -m unittest discover -s tests
"""

from __future__ import annotations

import json
import unittest

from relink.models import (
    UNSET,
    ConditionAll,
    ConditionCountry,
    ConditionDevice,
    ConditionNot,
    ConditionQuery,
    ConditionQueryQuery,
    DecodeError,
    Error,
    Geo,
    Link,
    PatchLink,
    Rule,
    decode,
    from_json,
    to_json,
)

LINK = {
    "code": "spring",
    "domain": None,
    "short_url": "https://rl.ink/spring",
    "destinations": [
        {"url": "https://example.com/a", "weight": 70, "healthy": True},
        {"url": "https://example.com/b", "weight": 30, "healthy": None},
    ],
    "redirect_type": 302,
    "expires_at": None,
    "max_clicks": 1000,
    "geo": {"mode": "deny", "countries": ["KP"]},
    "fallback_url": None,
    "enabled": True,
    "health_check": False,
    "health_checked_at": None,
    "rules": [
        {
            "if": {"all": [{"country": ["US"]}, {"not": {"device": ["bot"]}}]},
            "url": "https://example.com/us",
        },
        {
            "if": {"query": {"name": "ref", "values": ["mail"]}},
            "url": "https://example.com/mail",
        },
    ],
    "app": None,
    "protection": {"password": True, "max_attempts": 5},
    "conversion_window_days": None,
    "optimize_conversions": False,
    "tags": ["launch"],
    "folder": None,
    "takedown": None,
    "probation_until": None,
    "version": 3,
    "created_at": "2027-01-04T09:00:00Z",
    "updated_at": "2027-01-04T09:30:00Z",
    "a_property_from_a_newer_server": {"ignored": True},
}


class LinkTest(unittest.TestCase):
    def test_decodes_a_link(self) -> None:
        link = from_json(Link, json.loads(json.dumps(LINK)))
        self.assertEqual(link.code, "spring")
        self.assertIsNone(link.domain)
        self.assertEqual(link.redirect_type, 302)
        self.assertEqual([d.weight for d in link.destinations], [70, 30])
        self.assertIsNone(link.destinations[1].healthy)
        self.assertEqual(link.geo, Geo(mode="deny", countries=["KP"]))
        assert link.protection is not None
        self.assertIs(link.protection.password, True)
        self.assertEqual(link.protection.max_attempts, 5)
        self.assertIs(link.protection.consent, UNSET)

    def test_decodes_nested_conditions_by_their_key(self) -> None:
        link = from_json(Link, LINK)
        first = link.rules[0].if_
        self.assertIsInstance(first, ConditionAll)
        assert isinstance(first, ConditionAll)
        self.assertEqual(first.all[0], ConditionCountry(country=["US"]))
        self.assertEqual(first.all[1], ConditionNot(not_=ConditionDevice(device=["bot"])))
        self.assertEqual(
            link.rules[1].if_,
            ConditionQuery(query=ConditionQueryQuery(name="ref", values=["mail"])),
        )

    def test_round_trips_without_unknown_or_unset_fields(self) -> None:
        link = from_json(Link, LINK)
        expected = {k: v for k, v in LINK.items() if k != "a_property_from_a_newer_server"}
        self.assertEqual(to_json(link), expected)


class PatchTest(unittest.TestCase):
    def test_unset_is_left_out_and_none_is_null(self) -> None:
        patch = PatchLink(geo=None, tags=["a"], rules=[Rule(if_=ConditionCountry(country=["DE"]), url="https://example.com/de")])
        self.assertEqual(
            json.loads(json.dumps(to_json(patch))),
            {
                "geo": None,
                "tags": ["a"],
                "rules": [{"if": {"country": ["DE"]}, "url": "https://example.com/de"}],
            },
        )
        self.assertEqual(to_json(PatchLink()), {})
        self.assertFalse(UNSET)
        self.assertEqual(repr(UNSET), "UNSET")

    def test_decodes_absent_and_null_differently(self) -> None:
        self.assertIs(from_json(PatchLink, {}).geo, UNSET)
        self.assertIsNone(from_json(PatchLink, {"geo": None}).geo)


class ErrorTest(unittest.TestCase):
    def test_decodes_an_error(self) -> None:
        body = {"error": {"code": "not_found", "message": "no such link", "request_id": "r1"}}
        err = from_json(Error, body)
        self.assertEqual(err.error.code, "not_found")
        self.assertEqual(err.error.request_id, "r1")

    def test_rejects_what_does_not_fit(self) -> None:
        cases: list[tuple[type, object, str]] = [
            (Error, {"error": {"code": "nope", "message": "m", "request_id": "r"}}, "$.error.code"),
            (Error, {"error": {"code": "internal", "message": "m"}}, "request_id is missing"),
            (Error, [], "expected an object"),
            (Geo, {"mode": "allow", "countries": "US"}, "expected an array"),
            (Geo, {"mode": "allow", "countries": [1]}, "$.countries[0]"),
            (Link, {**LINK, "version": True}, "$.version"),
            (Link, {**LINK, "version": 1.5}, "$.version"),
            (Link, {**LINK, "redirect_type": 303}, "$.redirect_type"),
            (Link, {**LINK, "domain": 7}, "$.domain"),
            (Link, {**LINK, "rules": [{"if": {"planet": ["mars"]}, "url": "u"}]}, "matches no form"),
            (Link, {**LINK, "geo": {"mode": "allow", "countries": {}}}, "$.geo"),
        ]
        for cls, data, message in cases:
            with self.subTest(cls=cls.__name__, message=message):
                with self.assertRaises(DecodeError) as raised:
                    from_json(cls, data)
                self.assertIn(message, str(raised.exception))

    def test_decode_takes_unions(self) -> None:
        from relink.models import Condition

        self.assertEqual(decode(Condition, {"country": ["FR"]}), ConditionCountry(country=["FR"]))
        with self.assertRaises(DecodeError):
            decode(Condition, {"country": "FR"})


if __name__ == "__main__":
    unittest.main()
