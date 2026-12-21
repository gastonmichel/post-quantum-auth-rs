//! The scenarios of all the adapters, through the Workers adapter (QA-4, QA-11 layer 6).
//!
//! Each request and each response goes through the types of the runtime, as in an application.
//! A driver that fails panics, as a scenario that fails.
#![allow(clippy::unwrap_used, clippy::expect_used)]

use pqauth_core::Auth;
use pqauth_http::{AuthService, ClientAddressSource, PeerAddress, TrustedProxies};
use pqauth_testkit::adapters::{APPLICATION, Adapter, MOUNT, Reply};
use worker::{Body, Headers, HttpRequest, HttpResponse, Method, Request, RequestInit, Response};

use crate::check::{Check, equal};
use crate::serve::{Context, TESTS};
use crate::stub::bytes;

/// The service of the application of ADP-5.
struct Workers(AuthService);

impl Adapter for Workers {
    fn new(auth: Auth, proxies: &[&str]) -> Self {
        let source = if proxies.is_empty() {
            ClientAddressSource::Socket
        } else {
            ClientAddressSource::Proxies(TrustedProxies::new(proxies.iter().copied()).unwrap())
        };
        let service = AuthService::builder(auth).mount(MOUNT);
        Self(service.client_address(source).build().unwrap())
    }

    async fn send(&self, request: pqauth_testkit::adapters::Request) -> Reply {
        let headers = Headers::new();
        for (name, value) in request.headers {
            // A header value of the runtime is a text with one character for each byte.
            let value: String = value.iter().copied().map(char::from).collect();
            headers.append(name, &value).unwrap();
        }
        if let Some(address) = request.host_address {
            let address = address.to_string();
            headers.append("cf-connecting-ip", &address).unwrap();
        }
        let mut init = RequestInit::new();
        init.with_method(Method::from(request.method.to_owned()))
            .with_headers(headers)
            .with_body((!request.body.is_empty()).then(|| bytes(&request.body)));
        let url = format!("https://app.example{}", request.path);
        let sent = Request::new_with_init(&url, &init).unwrap();
        // In an application, the macro `event` of the `worker` crate does this conversion, and it
        // gives the reply if the conversion fails. No scenario that runs expects that reply. The
        // scenario `qa_4_adp_1_a_header_value_that_is_not_text_does_not_stop_the_request` waits.
        // When it runs, it must send its request through the macro, not through this driver.
        let mut sent = HttpRequest::try_from(sent)
            .expect("the driver cannot convert the request, thus the adapter does not get it");
        if let Some(address) = request.application_address {
            sent.extensions_mut().insert(PeerAddress(address));
        }
        let mut response = Response::try_from(self.fetch(sent).await).unwrap();
        let headers: Vec<_> = response.headers().entries().collect();
        let body = response.bytes().await.unwrap();
        Reply::new(response.status_code(), headers, &body)
    }
}

impl Workers {
    /// The fetch handler of the application: the auth routes, and one reply for each other path.
    async fn fetch(&self, request: HttpRequest) -> HttpResponse {
        let rest = request.uri().path().strip_prefix(MOUNT);
        if rest.is_some_and(|rest| rest.is_empty() || rest.starts_with('/')) {
            let served = pqauth_workers::serve(self.0.clone(), request).await;
            return served.unwrap();
        }
        let body = Response::from_bytes(APPLICATION.into()).unwrap();
        let body = HttpResponse::try_from(body).unwrap().into_body();
        http::Response::<Body>::new(body)
    }
}

/// Makes a test of each scenario, and a test that shows that the runner has each one. A scenario
/// that fails panics, and the runtime gives the failure.
macro_rules! scenarios {
    ($($name:ident),* $(,)?) => {
        $(
            pub(crate) async fn $name(_: Context) -> Check {
                pqauth_testkit::adapters::$name::<Workers>().await;
                Ok(())
            }
        )*

        pub(crate) async fn qa_4_the_adapter_runs_each_scenario_of_all_the_adapters(
            context: Context,
        ) -> Check {
            for name in pqauth_testkit::adapters::WAITING {
                context.note(format!("this scenario waits for a decision: {name}"));
            }
            let made = [$(stringify!($name)),*];
            let mut expected = pqauth_testkit::adapters::SCENARIOS.to_vec();
            // The runner uses `TESTS`. Thus a scenario that is only in this module does not run.
            let listed = TESTS.iter().map(|(name, _)| *name);
            let mut found: Vec<_> = listed
                .filter(|name| made.contains(name) || expected.contains(name))
                .collect();
            found.sort_unstable();
            expected.sort_unstable();
            equal(&found, &expected)
        }
    };
}

scenarios! {
    qa_4_adp_1_a_route_below_the_mount_point_gets_the_raw_path_and_the_raw_query,
    qa_4_adp_1_a_path_outside_the_mount_point_goes_to_the_application,
    qa_4_adp_1_a_mount_point_with_an_escape_goes_to_the_application,
    qa_4_adp_1_a_path_that_is_not_a_route_gives_the_problem_not_found,
    qa_4_adp_1_a_double_slash_after_the_mount_point_is_not_a_route,
    qa_4_adp_1_a_method_that_the_route_does_not_have_gives_405_with_allow,
    qa_4_adp_1_a_head_request_gives_the_status_and_the_headers,
    qa_4_adp_1_a_json_body_arrives_with_no_change,
    qa_4_adp_1_a_body_at_the_limit_passes_and_a_larger_body_gives_413,
    qa_4_adp_1_the_checks_of_the_request_come_before_the_read_of_a_large_body,
    qa_4_adp_1_each_cookie_of_a_response_is_a_separate_header_with_exact_attributes,
    qa_4_adp_1_the_session_cookie_gives_the_session_and_an_extended_session_sets_it_again,
    qa_4_adp_1_a_response_with_no_content_has_no_body_and_no_media_type,
    qa_4_adp_8_the_address_of_the_host_is_the_address_of_the_client,
    qa_4_adp_8_the_address_of_the_application_applies_only_with_no_address_of_the_host,
    qa_4_adp_8_with_no_address_the_reply_is_validation_failed,
    qa_4_adp_8_a_proxy_header_with_more_than_one_value_applies_only_for_a_trusted_proxy,
    qa_4_adp_1_two_fields_with_one_name_are_one_list,
    qa_4_adp_1_the_flow_from_sign_up_to_sign_out_and_sign_in,
}
