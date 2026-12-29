use freeharbour_transport::tcp::TcpProvider;
use freeharbour_transport::torrent::*;
use freeharbour_transport::*;
use std::path::{Path, PathBuf};

fn tempdir(tag: &str) -> PathBuf {
    let d = std::env::temp_dir().join(format!(
        "fh-transport-{tag}-{}-{}",
        std::process::id(),
        std::time::SystemTime::now().duration_since(std::time::UNIX_EPOCH).unwrap().as_nanos()
    ));
    std::fs::create_dir_all(&d).unwrap();
    d
}

/// Deterministic pseudo-random bytes (no rand dep in tests).
fn blob(n: usize, seed: u8) -> Vec<u8> {
    let mut v = Vec::with_capacity(n);
    let mut x = seed as u32 | 1;
    while v.len() < n {
        x ^= x << 13;
        x ^= x >> 17;
        x ^= x << 5;
        v.extend_from_slice(&x.to_le_bytes());
    }
    v.truncate(n);
    v
}

#[cfg(feature = "iroh")]
#[tokio::test(flavor = "multi_thread")]
async fn iroh_two_endpoint_file_and_dir_transfer() {
    let dir = tempdir("iroh");
    let src = dir.join("model.safetensors");
    let data = blob(700_000, 7); // > 1 iroh chunk, not a round size
    std::fs::write(&src, &data).unwrap();

    // Provider endpoint seeds; a second, independent endpoint fetches
    // using only the ticket string. Local-only (direct UDP) where UDP
    // works; online/relay where the sandbox blocks UDP sends (EPERM).
    let udp_ok = std::net::UdpSocket::bind("127.0.0.1:0")
        .and_then(|s| s.send_to(b"x", "127.0.0.1:9"))
        .is_ok();
    eprintln!("iroh test mode: {}", if udp_ok { "local direct" } else { "online relay (UDP blocked)" });
    let spawn = |online: bool| async move {
        if online { IrohNode::spawn(None).await } else { IrohNode::spawn_local(None).await }
    };
    let provider = spawn(!udp_ok).await.unwrap();
    let (info, ticket) = provider.add_path(&src).await.unwrap();
    assert_eq!(info.size, data.len() as u64);
    assert_eq!(info.sha256, sha256_hex(&data));
    assert!(info.blake3.is_some());

    let fetcher = spawn(!udp_ok).await.unwrap();
    let dest = dir.join("out/model.safetensors");
    let got = fetcher.fetch(&Ticket::decode(&ticket.encode()).unwrap(), &dest).await.unwrap();
    assert_eq!(got.sha256, info.sha256);
    assert_eq!(std::fs::read(&dest).unwrap(), data);

    // Tampered ticket sha256 must be refused and leave no file.
    let mut bad = ticket.clone();
    bad.sha256 = sha256_hex(b"not the model");
    let bad_dest = dir.join("bad.bin");
    let err = fetcher.fetch(&bad, &bad_dest).await.unwrap_err();
    assert!(matches!(err, Error::Sha256Mismatch { .. }), "{err}");
    assert!(!bad_dest.exists());

    // Directory collection transfer with nested paths.
    let tree = dir.join("repo");
    std::fs::create_dir_all(tree.join("sub")).unwrap();
    std::fs::write(tree.join("config.json"), b"{\"a\":1}").unwrap();
    std::fs::write(tree.join("sub/weights.bin"), blob(50_000, 3)).unwrap();
    let (dinfo, dticket) = provider.add_dir(&tree).await.unwrap();
    assert!(dinfo.is_collection);
    assert_eq!(dinfo.entries.len(), 2);
    assert_eq!(dinfo.sha256, tree_root(&dinfo.entries));
    let dout = dir.join("repo-out");
    let dgot = fetcher.fetch(&dticket, &dout).await.unwrap();
    assert_eq!(dgot.sha256, dinfo.sha256);
    assert_eq!(std::fs::read(dout.join("config.json")).unwrap(), b"{\"a\":1}");
    assert_eq!(std::fs::read(dout.join("sub/weights.bin")).unwrap(), blob(50_000, 3));

    fetcher.shutdown().await;
    provider.shutdown().await;
    std::fs::remove_dir_all(&dir).ok();
}

#[tokio::test(flavor = "multi_thread")]
async fn tcp_fallback_transfer_and_refusal() {
    let dir = tempdir("tcp");
    let provider = TcpProvider::spawn("127.0.0.1:0".parse().unwrap()).await.unwrap();
    let data = blob(123_456, 9);
    let src = dir.join("data.bin");
    std::fs::write(&src, &data).unwrap();
    let (info, ticket) = provider.add_path(&src).unwrap();
    assert_eq!(info.sha256, sha256_hex(&data));

    let dest = dir.join("got.bin");
    let got = fetch_ticket_str(&ticket.encode(), &dest).await.unwrap();
    assert_eq!(got.sha256, info.sha256);
    assert_eq!(std::fs::read(&dest).unwrap(), data);

    // Unknown hash / tampered ticket: refused, nothing installed.
    let mut bad = ticket.clone();
    bad.sha256 = sha256_hex(b"other");
    let bad_dest = dir.join("bad.bin");
    assert!(fetch_ticket(&bad, &bad_dest).await.is_err());
    assert!(!bad_dest.exists());

    provider.shutdown();
    std::fs::remove_dir_all(&dir).ok();
}

#[test]
fn torrent_single_file_and_dir() {
    let dir = tempdir("torrent");
    // Single file spanning multiple pieces.
    let data = blob(200_000, 5);
    let f = dir.join("model file.bin");
    std::fs::write(&f, &data).unwrap();
    let opts = TorrentOptions {
        piece_length: 16 * 1024,
        trackers: vec!["udp://tracker.example:6969/announce".into()],
        ..Default::default()
    };
    let t = create_torrent(&f, &opts).unwrap();
    assert_eq!(t.total_size, 200_000);
    assert_eq!(t.piece_count, 13); // ceil(200000/16384)
    assert_eq!(t.file_count, 1);
    assert_eq!(info_hash_of_metainfo(&t.metainfo).unwrap(), t.info_hash_hex);
    assert!(t.magnet.starts_with(&format!("magnet:?xt=urn:btih:{}&dn=model%20file.bin&xl=200000&tr=udp%3A%2F%2F", t.info_hash_hex)), "{}", t.magnet);
    // Metainfo decodes and carries announce + info.length.
    let (root, used) = bdecode(&t.metainfo).unwrap();
    assert_eq!(used, t.metainfo.len());
    assert_eq!(root.get(b"announce").unwrap().as_bytes().unwrap(), b"udp://tracker.example:6969/announce");
    assert_eq!(root.get(b"info").unwrap().get(b"length").unwrap().as_int().unwrap(), 200_000);
    assert!(verify_torrent(&f, &t.metainfo).unwrap());
    // Corrupt a byte: verification fails.
    let mut corrupt = data.clone();
    corrupt[10] ^= 0xff;
    let cf = dir.join("corrupt.bin");
    std::fs::write(&cf, &corrupt).unwrap();
    assert!(!verify_torrent(&cf, &t.metainfo).unwrap());

    // Directory: multi-file info, sorted paths, pieces across file seams.
    let tree = dir.join("repo");
    std::fs::create_dir_all(tree.join("sub")).unwrap();
    std::fs::write(tree.join("a.txt"), blob(10_000, 1)).unwrap();
    std::fs::write(tree.join("sub/b.txt"), blob(10_000, 2)).unwrap();
    let dt = create_torrent(&tree, &TorrentOptions { piece_length: 16 * 1024, ..Default::default() }).unwrap();
    assert_eq!(dt.file_count, 2);
    assert_eq!(dt.total_size, 20_000);
    assert_eq!(dt.piece_count, 2);
    assert_eq!(info_hash_of_metainfo(&dt.metainfo).unwrap(), dt.info_hash_hex);
    let (root, _) = bdecode(&dt.metainfo).unwrap();
    let files = root.get(b"info").unwrap().get(b"files").unwrap().as_list().unwrap();
    assert_eq!(files.len(), 2);
    assert!(verify_torrent(&tree, &dt.metainfo).unwrap());

    // Piece-length suggestion + validation.
    assert_eq!(suggested_piece_length(1_000_000), 16 * 1024);
    assert!(suggested_piece_length(10_000_000_000) >= 1024 * 1024);
    assert!(create_torrent(&f, &TorrentOptions { piece_length: 1000, ..Default::default() }).is_err());

    std::fs::remove_dir_all(&dir).ok();
}

#[test]
fn bencode_roundtrip_and_errors() {
    let v = BValue::Dict(
        [
            (b"a".to_vec(), BValue::Int(-3)),
            (b"b".to_vec(), BValue::List(vec![BValue::Bytes(b"x".to_vec())])),
        ]
        .into_iter()
        .collect(),
    );
    let bytes = v.to_bytes();
    assert_eq!(bytes, b"d1:ai-3e1:bl1:xee");
    let (back, used) = bdecode(&bytes).unwrap();
    assert_eq!(back, v);
    assert_eq!(used, bytes.len());
    assert!(bdecode(b"d1:a").is_err());
    assert!(bdecode(b"5:ab").is_err());
    assert!(Path::new("x").is_relative());
}

#[cfg(feature = "iroh")]
#[tokio::test(flavor = "multi_thread")]
async fn iroh_persistent_store_keeps_endpoint_id() {
    // G-13: push --seed tickets name the endpoint id; a later `seed`
    // process with the same store must present the same id.
    let dir = tempdir("persist");
    let store = dir.join("iroh-store");
    let n1 = IrohNode::spawn_local(Some(&store)).await.unwrap();
    let id1 = n1.endpoint_id();
    let f = dir.join("w.bin");
    std::fs::write(&f, b"seeded-bytes").unwrap();
    let (_info, _ticket) = n1.add_path(&f).await.unwrap();
    n1.shutdown().await;
    let n2 = IrohNode::spawn_local(Some(&store)).await.unwrap();
    assert_eq!(n2.endpoint_id(), id1);
    n2.shutdown().await;
    std::fs::remove_dir_all(&dir).ok();
}
