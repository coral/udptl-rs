use std::net::UdpSocket;
use std::sync::Barrier;
use std::time::Duration;

use udptl::{UdptlConfig, UdptlError, UdptlPacket, UdptlSocket};

fn receive(socket: &UdpSocket) -> UdptlPacket {
    let mut buf = [0; 512];
    let len = socket.recv(&mut buf).unwrap();
    UdptlPacket::decode(&buf[..len]).unwrap()
}

fn assert_send_order(packets: &[UdptlPacket]) {
    for (index, packet) in packets.iter().enumerate() {
        assert_eq!(usize::from(packet.seq_number), index);
        let expected: Vec<_> = packets[..index]
            .iter()
            .rev()
            .take(3)
            .map(|previous| previous.primary_ifp.clone())
            .collect();
        assert_eq!(packet.redundant_ifps(), expected);
    }
    let mut payloads: Vec<_> = packets.iter().map(|packet| packet.primary_ifp[0]).collect();
    payloads.sort_unstable();
    assert_eq!(payloads, (0..packets.len() as u8).collect::<Vec<_>>());
}

#[test]
fn sync_failed_sends_preserve_sequence_and_history() {
    let receiver = UdpSocket::bind("127.0.0.1:0").unwrap();
    receiver
        .set_read_timeout(Some(Duration::from_secs(2)))
        .unwrap();
    let sender = UdptlSocket::with_config(
        UdpSocket::bind("127.0.0.1:0").unwrap(),
        UdptlConfig {
            max_packet_size: 8,
            ..UdptlConfig::default()
        },
    );
    assert!(matches!(
        sender.send_ifp(&[0]),
        Err(UdptlError::NotConnected)
    ));
    sender.connect(receiver.local_addr().unwrap());
    sender.send_ifp(&[1]).unwrap();
    assert_eq!(receive(&receiver), UdptlPacket::new(0, vec![1]));
    assert!(matches!(
        sender.send_ifp(&[0; 4]),
        Err(UdptlError::DatagramTooLarge { size: 9, limit: 8 })
    ));
    // An IPv4 socket cannot send to an IPv6 destination.
    sender.connect("[::1]:9".parse().unwrap());
    assert!(matches!(sender.send_ifp(&[0]), Err(UdptlError::Io(_))));
    sender.connect(receiver.local_addr().unwrap());
    sender.send_ifp(&[2]).unwrap();
    assert_eq!(
        receive(&receiver),
        UdptlPacket::with_redundancy(1, vec![2], vec![vec![1]])
    );
}

#[test]
fn sync_concurrent_sends_preserve_wire_order_and_history() {
    let receiver = UdpSocket::bind("127.0.0.1:0").unwrap();
    receiver
        .set_read_timeout(Some(Duration::from_secs(2)))
        .unwrap();
    let sender = UdptlSocket::new(UdpSocket::bind("127.0.0.1:0").unwrap());
    sender.connect(receiver.local_addr().unwrap());
    let barrier = Barrier::new(16);
    std::thread::scope(|scope| {
        for value in 0..16 {
            let sender = &sender;
            let barrier = &barrier;
            scope.spawn(move || {
                barrier.wait();
                sender.send_ifp(&[value]).unwrap();
            });
        }
    });
    let packets: Vec<_> = (0..16).map(|_| receive(&receiver)).collect();
    assert_send_order(&packets);
}

#[cfg(feature = "tokio")]
mod asynchronous {
    use super::*;
    use std::sync::Arc;
    use udptl::AsyncUdptlSocket;

    async fn receive(socket: &tokio::net::UdpSocket) -> UdptlPacket {
        let mut buf = [0; 512];
        let len = tokio::time::timeout(Duration::from_secs(2), socket.recv(&mut buf))
            .await
            .unwrap()
            .unwrap();
        UdptlPacket::decode(&buf[..len]).unwrap()
    }

    #[tokio::test]
    async fn failed_sends_preserve_sequence_and_history() {
        let receiver = tokio::net::UdpSocket::bind("127.0.0.1:0").await.unwrap();
        let sender = AsyncUdptlSocket::with_config(
            tokio::net::UdpSocket::bind("127.0.0.1:0").await.unwrap(),
            UdptlConfig {
                max_packet_size: 8,
                ..UdptlConfig::default()
            },
        );
        assert!(matches!(
            sender.send_ifp(&[0]).await,
            Err(UdptlError::NotConnected)
        ));
        sender.connect(receiver.local_addr().unwrap());
        sender.send_ifp(&[1]).await.unwrap();
        assert_eq!(receive(&receiver).await, UdptlPacket::new(0, vec![1]));
        assert!(matches!(
            sender.send_ifp(&[0; 4]).await,
            Err(UdptlError::DatagramTooLarge { size: 9, limit: 8 })
        ));
        sender.connect("[::1]:9".parse().unwrap());
        assert!(matches!(
            sender.send_ifp(&[0]).await,
            Err(UdptlError::Io(_))
        ));
        sender.connect(receiver.local_addr().unwrap());
        sender.send_ifp(&[2]).await.unwrap();
        assert_eq!(
            receive(&receiver).await,
            UdptlPacket::with_redundancy(1, vec![2], vec![vec![1]])
        );
    }

    #[tokio::test(flavor = "multi_thread", worker_threads = 2)]
    async fn concurrent_sends_preserve_wire_order_and_history() {
        let receiver = tokio::net::UdpSocket::bind("127.0.0.1:0").await.unwrap();
        let sender = Arc::new(AsyncUdptlSocket::new(
            tokio::net::UdpSocket::bind("127.0.0.1:0").await.unwrap(),
        ));
        sender.connect(receiver.local_addr().unwrap());
        let barrier = Arc::new(tokio::sync::Barrier::new(16));
        let mut tasks = tokio::task::JoinSet::new();
        for value in 0..16 {
            let sender = Arc::clone(&sender);
            let barrier = Arc::clone(&barrier);
            tasks.spawn(async move {
                barrier.wait().await;
                sender.send_ifp(&[value]).await.unwrap();
            });
        }
        while let Some(result) = tasks.join_next().await {
            result.unwrap();
        }
        let mut packets = Vec::new();
        for _ in 0..16 {
            packets.push(receive(&receiver).await);
        }
        assert_send_order(&packets);
    }
}
