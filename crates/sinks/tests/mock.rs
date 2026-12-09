use axum::{
    body::Bytes,
    extract::State,
    http::{HeaderMap, HeaderValue, Method, StatusCode, Uri},
    response::{IntoResponse, Response},
    routing::any,
    Router,
};
use std::sync::Arc;
use tokio::{net::TcpListener, sync::Mutex, task::JoinHandle};

#[derive(Debug, Clone)]
pub struct CapturedRequest {
    pub method: Method,
    pub path_and_query: String,
    pub headers: HeaderMap,
    pub body: Bytes,
}

#[derive(Clone)]
struct MockState {
    status: StatusCode,
    response_body: String,
    response_headers: Vec<(&'static str, &'static str)>,
    requests: Arc<Mutex<Vec<CapturedRequest>>>,
}

async fn capture(
    State(state): State<MockState>,
    method: Method,
    uri: Uri,
    headers: HeaderMap,
    body: Bytes,
) -> Response {
    state.requests.lock().await.push(CapturedRequest {
        method,
        path_and_query: uri
            .path_and_query()
            .map(|value| value.as_str().to_string())
            .unwrap_or_else(|| uri.path().to_string()),
        headers: headers.clone(),
        body,
    });

    let mut response = (state.status, state.response_body.clone()).into_response();
    for (name, value) in state.response_headers {
        response.headers_mut().insert(
            axum::http::HeaderName::from_static(name),
            HeaderValue::from_str(value).expect("valid mock response header"),
        );
    }
    response
}

pub struct MockServer {
    url: String,
    requests: Arc<Mutex<Vec<CapturedRequest>>>,
    task: JoinHandle<()>,
}

impl MockServer {
    pub async fn start(status: StatusCode, response_body: impl Into<String>) -> Self {
        Self::start_with_headers(status, response_body, Vec::new()).await
    }

    pub async fn start_with_headers(
        status: StatusCode,
        response_body: impl Into<String>,
        response_headers: Vec<(&'static str, &'static str)>,
    ) -> Self {
        let requests = Arc::new(Mutex::new(Vec::new()));
        let state = MockState {
            status,
            response_body: response_body.into(),
            response_headers,
            requests: Arc::clone(&requests),
        };
        let app = Router::new()
            .route("/*path", any(capture))
            .route("/", any(capture))
            .with_state(state);
        let listener = TcpListener::bind("127.0.0.1:0")
            .await
            .expect("bind local test listener");
        let address = listener.local_addr().expect("local listener address");
        let task = tokio::spawn(async move {
            axum::serve(listener, app)
                .await
                .expect("test axum server failed");
        });
        Self {
            url: format!("http://{address}"),
            requests,
            task,
        }
    }

    pub fn url(&self) -> String {
        format!("{}/webhook", self.url)
    }

    pub fn base_url(&self) -> String {
        self.url.clone()
    }

    pub async fn requests(&self) -> Vec<CapturedRequest> {
        self.requests.lock().await.clone()
    }
}

impl Drop for MockServer {
    fn drop(&mut self) {
        self.task.abort();
    }
}
