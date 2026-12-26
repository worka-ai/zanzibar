use super::*;
use keldra::v1::keldra_server::{Keldra, KeldraServer};
use keldra::v1::{ClientConnectionEvent, ServerConnectionEvent};
use tokio::net::TcpListener;
use tokio::sync::{Notify, mpsc};
use tonic::Request;
use tonic::codegen::tokio_stream::wrappers::{ReceiverStream, TcpListenerStream};
use tonic::transport::{Endpoint, Server};

struct Peer(Arc<Notify>);

#[tonic::async_trait]
impl Keldra for Peer {
    type OpenConnectionStream = ReceiverStream<Result<ServerConnectionEvent, Status>>;

    async fn open_connection(
        &self,
        request: Request<tonic::Streaming<ClientConnectionEvent>>,
    ) -> Result<Response<Self::OpenConnectionStream>, Status> {
        let (sender, receiver) = mpsc::channel(1);
        let close = Arc::clone(&self.0);
        tokio::spawn(async move {
            close.notified().await;
            drop(sender);
            drop(request);
        });
        Ok(Response::new(ReceiverStream::new(receiver)))
    }
}

#[tokio::test]
async fn idle_peer_close_invalidates_a_still_current_session_before_the_next_operation() {
    let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let address = listener.local_addr().unwrap();
    let close = Arc::new(Notify::new());
    let server = tokio::spawn(
        Server::builder()
            .add_service(KeldraServer::new(Peer(Arc::clone(&close))))
            .serve_with_incoming(TcpListenerStream::new(listener)),
    );
    let channel = Endpoint::from_shared(format!("http://{address}"))
        .unwrap()
        .connect()
        .await
        .unwrap();
    let stream = Stream {
        connection: Connection::open(channel, "test-token").await.unwrap(),
        refresh_at: Instant::now() + Duration::from_secs(60),
        closed: AtomicBool::new(false),
    };
    assert!(stream.usable());
    close.notify_one();
    tokio::time::timeout(Duration::from_secs(5), async {
        while !stream.connection.is_closed() {
            tokio::task::yield_now().await;
        }
    })
    .await
    .expect("SDK observes closure while idle");
    assert!(!stream.closed.load(Ordering::Relaxed));
    assert!(Instant::now() < stream.refresh_at);
    assert!(!stream.usable());
    server.abort();
}
