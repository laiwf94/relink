//! The relink origin server. The binary (`src/main.rs`) documents
//! configuration and `docs/DESIGN.md` the design. Roughly in request order:
//! [`redirect`] is `GET /{code}`, on top of [`resolver`], [`cache`] and
//! [`singleflight`]; [`limiter`] holds click leases; [`clicks`] is the
//! analytics pipeline; [`api`], [`auth`] and [`ratelimit`] are the management
//! API, and [`tenant`] scopes each of its requests to one workspace;
//! [`audit`] records every change in a hash chain per workspace, and
//! [`quota`] holds plans, limits and usage; [`domains`] adds custom
//! domains, verified through [`dns`], and routes redirects by `Host`;
//! [`acme`] gets their certificates from an ACME CA, with [`der`] for the
//! certificate request, and [`tls`] serves them, by SNI, with their keys
//! encrypted at rest;
//! [`oidc`] signs people in and [`session`] keeps them signed in; [`trust`]
//! decides which forwarding headers to believe; [`schedule`] keeps each
//! link's version history and applies scheduled changes; [`protect`] puts
//! a password or consent page in front of a link; [`experiments`] tests a
//! split's destinations against each other with always-valid p-values;
//! [`health`] probes destinations; [`webhooks`] tells a workspace's endpoints about link
//! changes, expiries and health; [`jobs`] runs imports, exports and bulk
//! patches in the background; [`templates`] holds link templates and their
//! UTM rules, applied when a link is created; [`qr`] draws a link's QR
//! code; [`reputation`] fetches blocklist feeds and refuses links to
//! what they list; [`kvsync`] publishes links for the edge; [`region`] forwards a
//! regional origin's API writes to the primary region; [`store`] is
//! Postgres and [`server`] wires it together; [`cli`] parses the key
//! commands. The rules shared with the edge come from `relink_core` and are
//! re-exported below.

pub mod abuse;
pub mod acme;
pub mod analytics;
pub mod api;
pub mod api_v2;
pub mod audit;
pub mod auth;
pub mod bandit;
pub mod cache;
pub mod cli;
pub mod clicks;
pub mod code;
pub mod codefilter;
pub mod config;
pub mod console;
pub mod conversions;
pub mod der;
pub mod device;
pub mod dns;
pub mod domains;
pub mod experiments;
pub mod health;
pub mod invite;
pub mod jobs;
pub mod keys;
pub mod kvsync;
pub mod limiter;
pub mod live;
pub mod members;
pub mod metrics;
pub mod oidc;
pub mod partitions;
pub mod protect;
pub mod qr;
pub mod quota;
pub mod ratelimit;
pub mod redirect;
pub mod region;
pub mod reputation;
pub mod resolver;
pub mod schedule;
pub mod server;
pub mod session;
pub mod singleflight;
pub mod store;
pub mod templates;
pub mod tenant;
pub mod tls;
pub mod trust;
pub mod util;
pub mod velocity;
pub mod webhooks;

pub use relink_core::{abtest, classify, destination, hll, model, netguard, rules, rules_v2};
