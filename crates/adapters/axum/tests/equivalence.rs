//! The scenarios of all the adapters, through the axum adapter (QA-4, QA-11 layer 6).
#![allow(clippy::unwrap_used, clippy::expect_used)]

use core::net::SocketAddr;

use axum::Router;
use axum::body::{Body, to_bytes};
use axum::extract::ConnectInfo;
use axum::routing::any;
use pqauth_core::Auth;
use pqauth_http::{AuthService, ClientAddressSource, PeerAddress, TrustedProxies};
use pqauth_testkit::adapters::{APPLICATION, Adapter, MOUNT, Reply, Request};
use tower_service::Service as _;

/// The application of ADP-3: the auth routes, and one handler for each other path.
struct Axum(Router);

impl Adapter for Axum {
    fn new(auth: Auth, proxies: &[&str]) -> Self {
        let source = if proxies.is_empty() {
            ClientAddressSource::Socket
        } else {
            ClientAddressSource::Proxies(TrustedProxies::new(proxies.iter().copied()).unwrap())
        };
        let service = AuthService::builder(auth).client_address(source);
        let service = pqauth_axum::service(service.build().unwrap());
        // A body of bytes gives no media type to the reply.
        let application = any(|| async { Body::from(APPLICATION) });
        let router = Router::new().nest_service(MOUNT, service);
        Self(router.fallback_service(application))
    }

    async fn send(&self, request: Request) -> Reply {
        let mut sent = axum::http::Request::builder()
            .method(request.method)
            .uri(request.path);
        for (name, value) in request.headers {
            sent = sent.header(name, value);
        }
        let mut sent = sent.body(Body::from(request.body)).unwrap();
        if let Some(address) = request.host_address {
            // `into_make_service_with_connect_info` puts the same extension in each request.
            let peer = SocketAddr::new(address, 50_000);
            sent.extensions_mut().insert(ConnectInfo(peer));
        }
        if let Some(address) = request.application_address {
            sent.extensions_mut().insert(PeerAddress(address));
        }
        let (parts, body) = self.0.clone().call(sent).await.unwrap().into_parts();
        let body = to_bytes(body, usize::MAX).await.unwrap();
        Reply::new(parts.status.as_u16(), &parts.headers, &body)
    }
}

pqauth_testkit::adapter_scenarios! { Axum;
    #[test] fn qa_4_adp_1_a_route_below_the_mount_point_gets_the_raw_path_and_the_raw_query;
    #[test] fn qa_4_adp_1_a_path_outside_the_mount_point_goes_to_the_application;
    #[test] fn qa_4_adp_1_a_mount_point_with_an_escape_goes_to_the_application;
    #[test] fn qa_4_adp_1_a_path_that_is_not_a_route_gives_the_problem_not_found;
    #[test] fn qa_4_adp_1_a_double_slash_after_the_mount_point_is_not_a_route;
    #[test] fn qa_4_adp_1_a_method_that_the_route_does_not_have_gives_405_with_allow;
    #[test] fn qa_4_adp_1_a_head_request_gives_the_status_and_the_headers;
    #[test] fn qa_4_adp_1_a_json_body_arrives_with_no_change;
    #[test] fn qa_4_adp_1_a_body_at_the_limit_passes_and_a_larger_body_gives_413;
    #[test] fn qa_4_adp_1_the_checks_of_the_request_come_before_the_read_of_a_large_body;
    #[test] fn qa_4_adp_1_each_cookie_of_a_response_is_a_separate_header_with_exact_attributes;
    #[test] fn qa_4_adp_1_the_session_cookie_gives_the_session_and_an_extended_session_sets_it_again;
    #[test] fn qa_4_adp_1_a_response_with_no_content_has_no_body_and_no_media_type;
    #[test] fn qa_4_adp_8_the_address_of_the_host_is_the_address_of_the_client;
    #[test] fn qa_4_adp_8_the_address_of_the_application_applies_only_with_no_address_of_the_host;
    #[test] fn qa_4_adp_8_with_no_address_the_reply_is_validation_failed;
    #[test] fn qa_4_adp_8_a_proxy_header_with_more_than_one_value_applies_only_for_a_trusted_proxy;
    #[test] fn qa_4_adp_1_a_header_value_that_is_not_text_does_not_stop_the_request;
    #[test] fn qa_4_adp_1_a_path_with_dot_segments_is_not_a_route;
    #[test] fn qa_4_adp_1_two_cookie_fields_are_one_list_of_cookies;
    #[test] fn qa_4_adp_1_two_fields_with_one_name_are_one_list;
    #[test] fn qa_4_adp_1_the_flow_from_sign_up_to_sign_out_and_sign_in;
    #[test] fn qa_4_pky_10_a_passkey_signs_in_only_in_the_browser_of_the_passkey_cookie;
    #[test] fn qa_4_pky_12_a_passkey_is_the_second_factor_and_does_a_step_up;
    #[test] fn qa_4_pky_13_a_passkey_signs_up_and_only_the_same_browser_gets_a_session;
    #[test] fn qa_4_pky_14_a_classical_passkey_is_only_a_second_factor;
    #[test] fn qa_4_pky_11_a_deny_after_a_completed_sign_in_deletes_the_new_passkey;
}
