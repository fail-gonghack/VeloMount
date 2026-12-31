// Copyright 2026 VeloMount Contributors
// SPDX-License-Identifier: Apache-2.0

//! Cloud & WebDAV (OpenDAL) Windows network drive mounter CLI and live WinFsp E2E self-test.
//!
//! Usage:
//!   cargo run -p velomount-core --example cloud_mount -- --self-test
//!   cargo run -p velomount-core --example cloud_mount -- webdav \
//!       --endpoint https://nas.example.com/dav --user alice --password secret --mount X:
//!   cargo run -p velomount-core --example cloud_mount -- s3 \
//!       --endpoint http://127.0.0.1:9000 --bucket my-bucket --region auto \
//!       --access-key AKIA... --secret-key SECRET... --mount X:

#![forbid(unsafe_code)]

use std::collections::{BTreeMap, BTreeSet, HashMap};
use std::fs;
use std::io::{Read, Seek, SeekFrom};
use std::path::PathBuf;
use std::sync::{Arc, Mutex};
use std::time::Duration;

use tokio::io::{AsyncReadExt, AsyncWriteExt};
use tokio::net::TcpListener;

use velomount_core::{
    winfsp_dl::{FileSystemHost, MountOptions},
    ChunkCacheConfig, CloudBackend, CloudConfig, CloudProvider, SecretString, StagingConfig,
    VeloVfs, VeloVfsConfig,
};

#[derive(Default)]
struct LiveWebDavStore {
    files: BTreeMap<String, Vec<u8>>,
    dirs: BTreeSet<String>,
    range_reads: usize,
    put_uploads: usize,
    move_ops: usize,
}

fn ensure_slash(p: &str) -> String {
    if p == "/" {
        String::from("/")
    } else {
        format!("{}/", p.trim_end_matches('/'))
    }
}

fn build_propfind(st: &LiveWebDavStore, clean_path: &str, depth: &str) -> Option<String> {
    let dir_key = ensure_slash(clean_path);
    let file_key = clean_path.trim_end_matches('/');
    let mut items = String::new();

    if let Some(bytes) = st.files.get(file_key) {
        items.push_str(&format!(
            "<D:response><D:href>{file_key}</D:href><D:propstat><D:prop>\
             <D:getcontentlength>{}</D:getcontentlength>\
             <D:getlastmodified>Thu, 24 Dec 2026 00:00:00 GMT</D:getlastmodified>\
             </D:prop><D:status>HTTP/1.1 200 OK</D:status></D:propstat></D:response>",
            bytes.len()
        ));
    } else if st.dirs.contains(&dir_key) {
        items.push_str(&format!(
            "<D:response><D:href>{dir_key}</D:href><D:propstat><D:prop>\
             <D:resourcetype><D:collection/></D:resourcetype>\
             </D:prop><D:status>HTTP/1.1 200 OK</D:status></D:propstat></D:response>"
        ));
        if depth != "0" {
            for d in &st.dirs {
                if d == &dir_key {
                    continue;
                }
                if let Some(rem) = d.strip_prefix(&dir_key) {
                    let trimmed = rem.trim_end_matches('/');
                    if !trimmed.is_empty() && !trimmed.contains('/') {
                        items.push_str(&format!(
                            "<D:response><D:href>{d}</D:href><D:propstat><D:prop>\
                             <D:resourcetype><D:collection/></D:resourcetype>\
                             </D:prop><D:status>HTTP/1.1 200 OK</D:status></D:propstat></D:response>"
                        ));
                    }
                }
            }
            for (f, data) in &st.files {
                if let Some(rem) = f.strip_prefix(&dir_key) {
                    if !rem.is_empty() && !rem.contains('/') {
                        items.push_str(&format!(
                            "<D:response><D:href>{f}</D:href><D:propstat><D:prop>\
                             <D:getcontentlength>{}</D:getcontentlength>\
                             <D:getlastmodified>Thu, 24 Dec 2026 00:00:00 GMT</D:getlastmodified>\
                             </D:prop><D:status>HTTP/1.1 200 OK</D:status></D:propstat></D:response>",
                            data.len()
                        ));
                    }
                }
            }
        }
    } else {
        return None;
    }

    Some(format!(
        "<?xml version=\"1.0\" encoding=\"utf-8\"?><D:multistatus xmlns:D=\"DAV:\">{items}</D:multistatus>"
    ))
}

fn parse_range(hdr: &str, total: usize) -> Option<(usize, usize)> {
    let spec = hdr.strip_prefix("bytes=")?;
    let (s_str, e_str) = spec.split_once('-')?;
    let start: usize = s_str.parse().ok()?;
    if start >= total {
        return None;
    }
    let end = if e_str.is_empty() {
        total - 1
    } else {
        e_str.parse::<usize>().ok()?.min(total - 1)
    };
    if start > end {
        return None;
    }
    Some((start, end))
}

async fn read_req(
    sock: &mut tokio::net::TcpStream,
) -> Option<(String, String, HashMap<String, String>, Vec<u8>)> {
    let mut raw = Vec::new();
    let mut buf = [0u8; 4096];
    let header_end;
    loop {
        let n = sock.read(&mut buf).await.ok()?;
        if n == 0 {
            return None;
        }
        raw.extend_from_slice(&buf[..n]);
        if let Some(pos) = raw.windows(4).position(|w| w == b"\r\n\r\n") {
            header_end = pos + 4;
            break;
        }
    }
    let header_text = String::from_utf8_lossy(&raw[..header_end - 4]);
    let mut lines = header_text.lines();
    let req_line = lines.next()?;
    let mut parts = req_line.split_whitespace();
    let method = parts.next()?.to_string();
    let target = parts.next()?.to_string();
    let mut headers = HashMap::new();
    for line in lines {
        if let Some((k, v)) = line.split_once(':') {
            headers.insert(k.trim().to_ascii_lowercase(), v.trim().to_string());
        }
    }
    let cl: usize = headers
        .get("content-length")
        .and_then(|v| v.parse().ok())
        .unwrap_or(0);
    let mut body = raw[header_end..].to_vec();
    while body.len() < cl {
        let n = sock.read(&mut buf).await.ok()?;
        if n == 0 {
            break;
        }
        body.extend_from_slice(&buf[..n]);
    }
    body.truncate(cl);
    Some((method, target, headers, body))
}

async fn send_resp(
    sock: &mut tokio::net::TcpStream,
    status: u16,
    reason: &str,
    headers: &[(&str, &str)],
    body: &[u8],
) -> std::io::Result<()> {
    let mut head = format!(
        "HTTP/1.1 {status} {reason}\r\nContent-Length: {}\r\nConnection: keep-alive\r\n",
        body.len()
    );
    for (k, v) in headers {
        head.push_str(&format!("{k}: {v}\r\n"));
    }
    head.push_str("\r\n");
    sock.write_all(head.as_bytes()).await?;
    if !body.is_empty() {
        sock.write_all(body).await?;
    }
    sock.flush().await
}

async fn start_embedded_webdav() -> (String, Arc<Mutex<LiveWebDavStore>>) {
    let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let port = listener.local_addr().unwrap().port();
    let store = Arc::new(Mutex::new(LiveWebDavStore::default()));
    store.lock().unwrap().dirs.insert("/".into());

    let store_bg = store.clone();
    tokio::spawn(async move {
        while let Ok((mut sock, _)) = listener.accept().await {
            let store_c = store_bg.clone();
            tokio::spawn(async move {
                loop {
                    let Some((method, target, headers, body)) = read_req(&mut sock).await else {
                        break;
                    };
                    let raw_path = target.split('?').next().unwrap_or("/");
                    let clean_path = if raw_path.is_empty() { "/" } else { raw_path };
                    match method.as_str() {
                        "PROPFIND" => {
                            let depth = headers.get("depth").map(String::as_str).unwrap_or("1");
                            let xml_opt = {
                                let st = store_c.lock().unwrap();
                                build_propfind(&st, clean_path, depth)
                            };
                            match xml_opt {
                                Some(xml) => {
                                    let _ = send_resp(
                                        &mut sock,
                                        207,
                                        "Multi-Status",
                                        &[("Content-Type", "application/xml; charset=utf-8")],
                                        xml.as_bytes(),
                                    )
                                    .await;
                                }
                                None => {
                                    let _ = send_resp(&mut sock, 404, "Not Found", &[], b"").await;
                                }
                            }
                        }
                        "MKCOL" => {
                            store_c.lock().unwrap().dirs.insert(ensure_slash(clean_path));
                            let _ = send_resp(&mut sock, 201, "Created", &[], b"").await;
                        }
                        "PUT" => {
                            {
                                let mut st = store_c.lock().unwrap();
                                st.files
                                    .insert(clean_path.trim_end_matches('/').into(), body);
                                st.put_uploads += 1;
                            }
                            let _ = send_resp(&mut sock, 201, "Created", &[], b"").await;
                        }
                        "GET" => {
                            let data_opt = store_c
                                .lock()
                                .unwrap()
                                .files
                                .get(clean_path.trim_end_matches('/'))
                                .cloned();
                            match data_opt {
                                Some(data) => {
                                    if let Some(r_hdr) = headers.get("range") {
                                        store_c.lock().unwrap().range_reads += 1;
                                        if let Some((s, e)) = parse_range(r_hdr, data.len()) {
                                            let cr = format!("bytes {s}-{e}/{}", data.len());
                                            let _ = send_resp(
                                                &mut sock,
                                                206,
                                                "Partial Content",
                                                &[("Content-Range", cr.as_str())],
                                                &data[s..=e],
                                            )
                                            .await;
                                        } else {
                                            let _ = send_resp(
                                                &mut sock,
                                                416,
                                                "Range Not Satisfiable",
                                                &[],
                                                b"",
                                            )
                                            .await;
                                        }
                                    } else {
                                        let _ = send_resp(&mut sock, 200, "OK", &[], &data).await;
                                    }
                                }
                                None => {
                                    let _ = send_resp(&mut sock, 404, "Not Found", &[], b"").await;
                                }
                            }
                        }
                        "MOVE" => {
                            let dest_raw = headers.get("destination").cloned().unwrap_or_default();
                            let dest_path = dest_raw
                                .split("://")
                                .nth(1)
                                .and_then(|r| r.find('/').map(|i| &r[i..]))
                                .unwrap_or(dest_raw.as_str());
                            let src_k = clean_path.trim_end_matches('/').to_string();
                            let dst_k = dest_path.trim_end_matches('/').to_string();
                            let src_dir = ensure_slash(clean_path);
                            let dst_dir = ensure_slash(dest_path);
                            let moved = {
                                let mut st = store_c.lock().unwrap();
                                if let Some(v) = st.files.remove(&src_k) {
                                    st.files.insert(dst_k, v);
                                    st.move_ops += 1;
                                    true
                                } else if st.dirs.contains(&src_dir) {
                                    let moved_dirs: Vec<String> = st
                                        .dirs
                                        .iter()
                                        .filter(|d| *d == &src_dir || d.starts_with(&src_dir))
                                        .cloned()
                                        .collect();
                                    for d in &moved_dirs {
                                        st.dirs.remove(d);
                                    }
                                    for d in moved_dirs {
                                        let suffix = d.strip_prefix(&src_dir).unwrap_or("");
                                        st.dirs.insert(format!("{dst_dir}{suffix}"));
                                    }
                                    let moved_files: Vec<(String, Vec<u8>)> = st
                                        .files
                                        .keys()
                                        .filter(|f| f.starts_with(&src_dir))
                                        .cloned()
                                        .collect::<Vec<_>>()
                                        .into_iter()
                                        .filter_map(|k| st.files.remove(&k).map(|v| (k, v)))
                                        .collect();
                                    for (k, v) in moved_files {
                                        let suffix = k.strip_prefix(&src_dir).unwrap_or("");
                                        st.files.insert(format!("{dst_dir}{suffix}"), v);
                                    }
                                    st.move_ops += 1;
                                    true
                                } else {
                                    false
                                }
                            };
                            let status = if moved { (201, "Created") } else { (404, "Not Found") };
                            let _ = send_resp(&mut sock, status.0, status.1, &[], b"").await;
                        }
                        "DELETE" => {
                            {
                                let mut st = store_c.lock().unwrap();
                                st.files.remove(clean_path.trim_end_matches('/'));
                                st.dirs.remove(&ensure_slash(clean_path));
                            }
                            let _ = send_resp(&mut sock, 204, "No Content", &[], b"").await;
                        }
                        _ => {
                            let _ =
                                send_resp(&mut sock, 405, "Method Not Allowed", &[], b"").await;
                        }
                    }
                }
            });
        }
    });

    (format!("http://127.0.0.1:{port}"), store)
}

fn run_self_test() -> Result<(), Box<dyn std::error::Error>> {
    println!("=== VeloMount Phase 4A OpenDAL Cloud/WebDAV Live WinFsp Mount Self-Test ===");
    let srv_rt = tokio::runtime::Builder::new_multi_thread()
        .worker_threads(2)
        .enable_all()
        .build()?;

    let (endpoint, store) = srv_rt.block_on(start_embedded_webdav());
    let stream_payload: Vec<u8> = (0..(512 * 1024)).map(|i| ((i * 31 + 5) % 251) as u8).collect();
    {
        let mut st = store.lock().unwrap();
        st.dirs.insert("/CloudDocs/".into());
        st.files
            .insert("/CloudDocs/Stream512K.bin".into(), stream_payload.clone());
    }

    let cfg = CloudConfig::new(CloudProvider::WebDav {
        endpoint,
        username: None,
        password: None,
        token: None,
        disable_depth_infinity: true,
    });
    let backend = Arc::new(CloudBackend::connect(cfg)?);

    let vfs = VeloVfs::new(
        backend,
        VeloVfsConfig {
            volume_label: String::from("VeloDAV"),
            chunk_cache: ChunkCacheConfig {
                chunk_size: 64 * 1024,
                max_cache_bytes: 512 * 1024,
                read_ahead_chunks: 1,
                ..ChunkCacheConfig::default()
            },
            staging: StagingConfig::default(),
            ..VeloVfsConfig::default()
        },
    )?;

    let mut host = FileSystemHost::new(
        vfs,
        MountOptions::network("velomount", "webdav_e2e")
            .with_file_system_name("VeloDAV")
            .with_file_info_timeout_ms(0),
    )?;
    let mp = host.mount(None)?;
    let root = PathBuf::from(format!("{mp}\\"));
    println!("[1/5] Mounted live OpenDAL WebDAV drive at {mp}\\");

    // 2. Random offset read via WinFsp -> ChunkCache -> HTTP Range
    {
        let mut f = fs::File::open(root.join("CloudDocs").join("Stream512K.bin"))?;
        f.seek(SeekFrom::Start(200_000))?;
        let mut slice = vec![0u8; 16_384];
        f.read_exact(&mut slice)?;
        assert_eq!(&slice[..], &stream_payload[200_000..200_000 + 16_384]);
    }
    assert!(
        store.lock().unwrap().range_reads >= 1,
        "Expected HTTP Range requests on random WinFsp read"
    );
    println!(
        "[2/5] Verified random-offset seek/read via HTTP Range (range_reads = {})",
        store.lock().unwrap().range_reads
    );

    // 3. Staged write + immediate Read-After-Write + background PUT upload
    fs::write(
        root.join("CloudDocs").join("NewNote.txt"),
        b"Hello from WinFsp over OpenDAL WebDAV!",
    )?;
    assert_eq!(
        fs::read_to_string(root.join("CloudDocs").join("NewNote.txt"))?,
        "Hello from WinFsp over OpenDAL WebDAV!"
    );
    assert!(host.fs().flush_pending_uploads(Duration::from_secs(5)));
    assert_eq!(
        store.lock().unwrap().files.get("/CloudDocs/NewNote.txt").unwrap(),
        b"Hello from WinFsp over OpenDAL WebDAV!"
    );
    println!("[3/5] Verified staged write, Read-After-Write, and background WebDAV PUT upload");

    // 4. File & Folder Rename (WebDAV MOVE) + Delete (WebDAV DELETE)
    fs::rename(
        root.join("CloudDocs").join("NewNote.txt"),
        root.join("CloudDocs").join("MovedNote.txt"),
    )?;
    assert!(store
        .lock()
        .unwrap()
        .files
        .contains_key("/CloudDocs/MovedNote.txt"));
    fs::remove_file(root.join("CloudDocs").join("MovedNote.txt"))?;
    assert!(!store
        .lock()
        .unwrap()
        .files
        .contains_key("/CloudDocs/MovedNote.txt"));

    // Real Windows WinFsp folder rename (`MoveFileExW` -> `IRP_MJ_SET_INFORMATION(FileRenameInformation)`)
    fs::rename(root.join("CloudDocs"), root.join("RenamedDocs"))?;
    host.fs().clear_caches();
    assert!(!root.join("CloudDocs").exists());
    assert!(root.join("RenamedDocs").is_dir());
    {
        let mut f = fs::File::open(root.join("RenamedDocs").join("Stream512K.bin"))?;
        f.seek(SeekFrom::Start(200_000))?;
        let mut slice = vec![0u8; 4096];
        f.read_exact(&mut slice)?;
        assert_eq!(&slice[..], &stream_payload[200_000..200_000 + 4096]);
    }
    // Case-only folder rename on live WinFsp mount
    fs::rename(root.join("RenamedDocs"), root.join("renameddocs"))?;
    host.fs().clear_caches();
    assert!(store.lock().unwrap().dirs.contains("/renameddocs/"));
    println!("[4/5] Verified Windows file+folder rename (WebDAV MOVE) and 2-phase delete (WebDAV DELETE)");

    host.unmount();
    println!("[5/5] Unmounted {mp}\\ cleanly.");
    println!("=== ALL PHASE 4A CLOUD/WEBDAV LIVE MOUNT TESTS PASSED! ===");
    Ok(())
}

fn main() -> Result<(), Box<dyn std::error::Error>> {
    let args: Vec<String> = std::env::args().skip(1).collect();
    if args.is_empty() || args.iter().any(|a| a == "--self-test") {
        return run_self_test();
    }

    let proto = args[0].as_str();
    let get_arg = |flag: &str| -> Option<String> {
        args.windows(2)
            .find(|w| w[0] == flag)
            .map(|w| w[1].clone())
    };
    let root = get_arg("--root").unwrap_or_else(|| String::from("/"));
    let mount_point = get_arg("--mount");

    let provider = match proto {
        "webdav" => {
            let endpoint = get_arg("--endpoint").ok_or("--endpoint required for webdav")?;
            CloudProvider::WebDav {
                endpoint,
                username: get_arg("--user"),
                password: get_arg("--password").map(SecretString::new),
                token: get_arg("--token").map(SecretString::new),
                disable_depth_infinity: true,
            }
        }
        "s3" => {
            let bucket = get_arg("--bucket").ok_or("--bucket required for s3")?;
            let region = get_arg("--region").unwrap_or_else(|| String::from("us-east-1"));
            CloudProvider::S3 {
                endpoint: get_arg("--endpoint"),
                bucket,
                region,
                access_key_id: get_arg("--access-key"),
                secret_access_key: get_arg("--secret-key").map(SecretString::new),
                virtual_host_style: args.iter().any(|a| a == "--vhost"),
            }
        }
        other => {
            return Err(format!("Unsupported protocol '{other}'. Use 'webdav', 's3', or '--self-test'.").into());
        }
    };

    let backend = Arc::new(CloudBackend::connect(CloudConfig::new(provider).with_root(root))?);
    let vfs = VeloVfs::new(backend, VeloVfsConfig::default())?;
    let mut host = FileSystemHost::new(
        vfs,
        MountOptions::network("velomount", proto).with_file_system_name("VeloCloud"),
    )?;
    let mp = host.mount(mount_point.as_deref())?;
    println!("Mounted {proto} drive at {mp}\\ — press Enter to unmount...");
    let mut line = String::new();
    let _ = std::io::stdin().read_line(&mut line);
    let _ = host.fs().flush_pending_uploads(Duration::from_secs(10));
    host.unmount();
    Ok(())
}
