//! The scenarios of all the adapters, through the Workers adapter (QA-4, QA-11 layer 6).
//!
//! Each request and each response goes through the types of the runtime, as in an application.
//! A driver that fails panics, as a scenario that fails.
#![allow(clippy::unwrap_used, clippy::expect_used)]

use pqauth_core::Auth;
use pqauth_http::{AuthService, ClientAddressSource, PeerAddress, TrustedProxies};
use pqauth_testkit::adapters::{APPLICATION, Adapter, MOUNT, Reply};
use pqauth_workers::IntoHttpRequest as _;
use worker::{Body, Headers, HttpResponse, Method, Request, RequestInit, Response};

use crate::check::{Check, equal};
use crate::serve::{Context, TESTS};
use crate::stub::{bytes, with_raw_url};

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
        // The driver does the work of the network of Cloudflare here. The network joins the `Cookie`
        // fields of a request with `; `, and the Worker gets one value (ADP-5). The local runtime
        // joins them with a comma. The test `adp_5_two_cookie_fields_of_the_runtime_fail_closed`
        // has the reply to that value.
        let (cookies, mut fields): (Vec<_>, Vec<_>) = request
            .headers
            .into_iter()
            .partition(|(name, _)| *name == "cookie");
        if !cookies.is_empty() {
            let cookies: Vec<_> = cookies.into_iter().map(|(_, value)| value).collect();
            fields.push(("cookie", cookies.join(b"; ".as_slice())));
        }
        for (name, value) in fields {
            // The runtime decodes the bytes of a header value as UTF-8. A byte that is not valid
            // becomes U+FFFD.
            let value = String::from_utf8_lossy(&value);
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
        let sent = with_raw_url(sent, &url).unwrap();
        let address = request.application_address.map(PeerAddress);
        let mut response = Response::try_from(self.fetch(sent, address).await).unwrap();
        let headers: Vec<_> = response.headers().entries().collect();
        let body = response.bytes().await.unwrap();
        Reply::new(response.status_code(), headers, &body)
    }
}

impl Workers {
    /// The fetch handler of the application: the auth routes, and one reply for each other path.
    /// The macro `event` of the `worker` crate gives the same type to a handler, and it does not
    /// examine the headers. The application puts `address` in the request extensions.
    async fn fetch(&self, request: Request, address: Option<PeerAddress>) -> HttpResponse {
        let path = request.path();
        let rest = path.strip_prefix(MOUNT);
        if rest.is_some_and(|rest| rest.is_empty() || rest.starts_with('/')) {
            let service = self.0.clone();
            let Some(address) = address else {
                return pqauth_workers::serve(service, request).await.unwrap();
            };
            let mut request = request.into_http_request().unwrap();
            request.extensions_mut().insert(address);
            return pqauth_workers::serve(service, request).await.unwrap();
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
    qa_4_adp_1_a_header_value_that_is_not_text_does_not_stop_the_request,
    qa_4_adp_1_a_path_with_dot_segments_is_not_a_route,
    qa_4_adp_1_two_cookie_fields_are_one_list_of_cookies,
    qa_4_adp_1_two_fields_with_one_name_are_one_list,
    qa_4_adp_1_the_flow_from_sign_up_to_sign_out_and_sign_in,
    qa_4_pky_10_a_passkey_signs_in_only_in_the_browser_of_the_passkey_cookie,
    qa_4_pky_12_a_passkey_is_the_second_factor_and_does_a_step_up,
    qa_4_pky_13_a_passkey_signs_up_and_only_the_same_browser_gets_a_session,
    qa_4_pky_14_a_classical_passkey_is_only_a_second_factor,
    qa_4_pky_11_a_deny_after_a_completed_sign_in_deletes_the_new_passkey,
}
