#![cfg_attr(not(debug_assertions), windows_subsystem = "windows")]

use base64::Engine;
use reqwest::{Client, Proxy};
use serde::{Deserialize, Serialize};
use std::io;
use std::net::IpAddr;
use std::path::PathBuf;
use std::sync::Mutex;
use std::time::{Duration, Instant};
use tauri::webview::{NewWindowResponse, WebviewWindowBuilder};
use tauri::{Manager, State, Theme};
use tokio::io::{AsyncRead, AsyncReadExt, AsyncWriteExt};
use tokio::net::{TcpListener, TcpStream};
use tokio::sync::watch;
use url::Url;

const USER_AGENT: &str = "Mozilla/5.0 (Windows NT 10.0; Win64; x64) AppleWebKit/537.36 (KHTML, like Gecko) Chrome/159.0.0.0 Safari/537.36";

const RETURN_BUTTON_SCRIPT: &str = r##"
(() => {
    if (!["chatgpt.com", "auth.openai.com", "accounts.google.com"].some(host => location.hostname === host || location.hostname.endsWith("." + host))) return;
    const mount = () => {
        if (!document.body || document.getElementById("chatgpt-desktop-proxy-button")) return;
        const button = document.createElement("button");
        button.id = "chatgpt-desktop-proxy-button";
        button.type = "button";
        button.textContent = "⚙ Настройки прокси";
        button.style.cssText = "position:fixed;z-index:2147483647;right:18px;top:18px;border:1px solid rgba(255,255,255,.16);border-radius:999px;background:#252525;color:#eee;padding:10px 15px;font:13px Arial,sans-serif;box-shadow:0 6px 24px #0006;cursor:pointer;opacity:.82;transition:opacity .15s,background .15s";
        button.onmouseenter = () => { button.style.opacity = "1"; button.style.background = "#343434"; };
        button.onmouseleave = () => { button.style.opacity = ".82"; button.style.background = "#252525"; };
        button.onclick = () => { location.href = "https://chatgpt-desktop.invalid/settings"; };
        document.body.appendChild(button);
    };
    document.addEventListener("DOMContentLoaded", () => {
        const observer = new MutationObserver(mount);
        if (document.body) observer.observe(document.body, { childList: true, subtree: true });
        mount();
    });
})();
"##;

#[derive(Clone, Serialize, Deserialize)]
#[serde(default)]
struct ProxySettings {
    enabled: bool,
    protocol: String,
    host: String,
    port: String,
    username: String,
    password: String,
}

impl Default for ProxySettings {
    fn default() -> Self {
        Self {
            enabled: false,
            protocol: "SOCKS5".to_string(),
            host: String::new(),
            port: String::new(),
            username: String::new(),
            password: String::new(),
        }
    }
}

#[derive(Serialize)]
struct ProxyTestResult {
    ok: bool,
    ping_ms: Option<u128>,
    ip: Option<String>,
    country: Option<String>,
    city: Option<String>,
    provider: Option<String>,
    chatgpt_status: String,
    details: String,
}

struct AppState {
    cache_dir: PathBuf,
    proxy_cancel: Mutex<Option<watch::Sender<bool>>>,
}

fn invalid_data(message: impl Into<String>) -> io::Error {
    io::Error::new(io::ErrorKind::InvalidData, message.into())
}

fn settings_path(state: &AppState) -> PathBuf {
    state.cache_dir.join("proxy.json")
}

fn validate_settings(settings: &ProxySettings) -> Result<u16, String> {
    if !settings.enabled {
        return Ok(0);
    }
    if settings.host.trim().is_empty() {
        return Err("Укажи IP-адрес или хост прокси.".to_string());
    }
    let port = settings
        .port
        .trim()
        .parse::<u16>()
        .map_err(|_| "Порт должен быть числом от 1 до 65535.".to_string())?;
    if port == 0 {
        return Err("Порт должен быть числом от 1 до 65535.".to_string());
    }
    if !settings.protocol.eq_ignore_ascii_case("HTTP")
        && !settings.protocol.eq_ignore_ascii_case("SOCKS5")
    {
        return Err("Выбери HTTP или SOCKS5.".to_string());
    }
    if settings.username.len() > 255 || settings.password.len() > 255 {
        return Err("Логин и пароль прокси не должны превышать 255 байт.".to_string());
    }
    Ok(port)
}

fn save_settings_to_disk(state: &AppState, settings: &ProxySettings) -> Result<(), String> {
    validate_settings(settings)?;
    std::fs::create_dir_all(&state.cache_dir).map_err(|error| error.to_string())?;
    let data = serde_json::to_vec_pretty(settings).map_err(|error| error.to_string())?;
    std::fs::write(settings_path(state), data).map_err(|error| error.to_string())
}

#[tauri::command]
fn load_proxy_settings(state: State<'_, AppState>) -> Result<ProxySettings, String> {
    let path = settings_path(&state);
    if !path.exists() {
        return Ok(ProxySettings::default());
    }
    let data = std::fs::read(path).map_err(|error| error.to_string())?;
    serde_json::from_slice(&data).map_err(|error| error.to_string())
}

#[tauri::command]
fn save_proxy_settings(
    settings: ProxySettings,
    state: State<'_, AppState>,
) -> Result<(), String> {
    save_settings_to_disk(&state, &settings)
}

fn build_http_proxy_url(settings: &ProxySettings, port: u16) -> String {
    let scheme = if settings.protocol.eq_ignore_ascii_case("HTTP") {
        "http"
    } else {
        "socks5"
    };
    let host = settings.host.trim();
    let host = if host.contains(':') && !host.starts_with('[') {
        format!("[{host}]")
    } else {
        host.to_string()
    };
    format!("{scheme}://{host}:{port}")
}

fn build_test_client(settings: &ProxySettings) -> Result<Client, String> {
    let mut builder = Client::builder()
        .timeout(Duration::from_secs(18))
        .user_agent(USER_AGENT);
    if settings.enabled {
        let port = validate_settings(settings)?;
        let mut proxy_url = Url::parse(&build_http_proxy_url(settings, port))
            .map_err(|error| error.to_string())?;
        let is_socks5 = settings.protocol.eq_ignore_ascii_case("SOCKS5");
        let has_credentials = !settings.username.is_empty() || !settings.password.is_empty();
        if is_socks5 && has_credentials {
            proxy_url
                .set_username(&settings.username)
                .map_err(|_| "Не удалось установить логин SOCKS5.".to_string())?;
            proxy_url
                .set_password(Some(&settings.password))
                .map_err(|_| "Не удалось установить пароль SOCKS5.".to_string())?;
        }
        let mut proxy = Proxy::all(proxy_url.as_str()).map_err(|error| error.to_string())?;
        if !is_socks5 && has_credentials {
            proxy = proxy.basic_auth(&settings.username, &settings.password);
        }
        builder = builder.proxy(proxy);
    } else {
        builder = builder.no_proxy();
    }
    builder.build().map_err(|error| error.to_string())
}

#[tauri::command]
async fn test_proxy(settings: ProxySettings) -> Result<ProxyTestResult, String> {
    validate_settings(&settings)?;
    let client = build_test_client(&settings)?;
    let started = Instant::now();
    let ip_response = client.get("https://ipapi.co/json/").send().await;
    let ping_ms = started.elapsed().as_millis();

    let mut ip = None;
    let mut country = None;
    let mut city = None;
    let mut provider = None;
    let mut details = String::new();

    match ip_response {
        Ok(response) => match response.json::<serde_json::Value>().await {
            Ok(value) => {
                ip = value.get("ip").and_then(|field| field.as_str()).map(str::to_string);
                country = value
                    .get("country_name")
                    .and_then(|field| field.as_str())
                    .map(str::to_string);
                city = value
                    .get("city")
                    .and_then(|field| field.as_str())
                    .map(str::to_string);
                provider = value
                    .get("org")
                    .and_then(|field| field.as_str())
                    .map(str::to_string);
                if ip.is_none() {
                    details = value
                        .get("reason")
                        .and_then(|field| field.as_str())
                        .unwrap_or("Сервис определения IP не вернул адрес.")
                        .to_string();
                }
            }
            Err(error) => details = format!("Не удалось прочитать данные IP: {error}"),
        },
        Err(error) => details = format!("Не удалось получить информацию о внешнем IP: {error}"),
    }

    let chatgpt_status = match client.get("https://chatgpt.com").send().await {
        Ok(response) => {
            let status = response.status();
            if status.is_success() || status.is_redirection() || status.as_u16() < 500 {
                format!("Доступен · HTTP {}", status.as_u16())
            } else {
                format!("Ошибка · HTTP {}", status.as_u16())
            }
        }
        Err(error) => format!("Недоступен · {error}"),
    };

    let chatgpt_ok = !chatgpt_status.starts_with("Недоступен")
        && !chatgpt_status.starts_with("Ошибка");
    let ok = chatgpt_ok && ip.is_some();
    if details.is_empty() && !chatgpt_ok {
        details = "Прокси отвечает, но ChatGPT недоступен через это подключение.".to_string();
    } else if details.is_empty() {
        details = if settings.enabled {
            "Прокси отвечает, внешний IP определён.".to_string()
        } else {
            "Прямое подключение работает, внешний IP определён.".to_string()
        };
    }

    Ok(ProxyTestResult {
        ok,
        ping_ms: Some(ping_ms),
        ip,
        country,
        city,
        provider,
        chatgpt_status,
        details,
    })
}

fn proxy_auth_header(settings: &ProxySettings) -> Option<String> {
    if settings.username.is_empty() && settings.password.is_empty() {
        return None;
    }
    let credentials = format!("{}:{}", settings.username, settings.password);
    let encoded = base64::engine::general_purpose::STANDARD.encode(credentials.as_bytes());
    Some(format!("Proxy-Authorization: Basic {encoded}\r\n"))
}

async fn read_http_head<R: AsyncRead + Unpin>(stream: &mut R) -> io::Result<Vec<u8>> {
    let mut result = Vec::with_capacity(1024);
    loop {
        let value = stream.read_u8().await?;
        result.push(value);
        let length = result.len();
        if length >= 4 && &result[length - 4..] == b"\r\n\r\n" {
            return Ok(result);
        }
        if length > 65536 {
            return Err(invalid_data("HTTP-заголовок слишком большой."));
        }
    }
}

fn status_code(head: &[u8]) -> Option<u16> {
    let text = String::from_utf8_lossy(head);
    text.lines()
        .next()?
        .split_whitespace()
        .nth(1)?
        .parse()
        .ok()
}

fn authority_parts(authority: &str) -> io::Result<(String, u16)> {
    let url = Url::parse(&format!("http://{authority}")).map_err(|error| invalid_data(error.to_string()))?;
    let host = url
        .host_str()
        .ok_or_else(|| invalid_data("Не удалось определить адрес назначения."))?
        .to_string();
    let port = url
        .port()
        .ok_or_else(|| invalid_data("В CONNECT-запросе отсутствует порт."))?;
    Ok((host, port))
}

async fn socks5_connect(
    stream: &mut TcpStream,
    settings: &ProxySettings,
    host: &str,
    port: u16,
) -> io::Result<()> {
    let has_auth = !settings.username.is_empty() || !settings.password.is_empty();
    if has_auth {
        stream.write_all(&[5, 2, 0, 2]).await?;
    } else {
        stream.write_all(&[5, 1, 0]).await?;
    }

    let mut method = [0u8; 2];
    stream.read_exact(&mut method).await?;
    if method[0] != 5 || method[1] == 255 {
        return Err(invalid_data("SOCKS5 прокси отклонил методы авторизации."));
    }

    if method[1] == 2 {
        let username = settings.username.as_bytes();
        let password = settings.password.as_bytes();
        if username.is_empty() && password.is_empty() {
            return Err(invalid_data("SOCKS5 требует логин и пароль."));
        }
        stream.write_all(&[1, username.len() as u8]).await?;
        stream.write_all(username).await?;
        stream.write_all(&[password.len() as u8]).await?;
        stream.write_all(password).await?;
        let mut auth_result = [0u8; 2];
        stream.read_exact(&mut auth_result).await?;
        if auth_result != [1, 0] {
            return Err(invalid_data("SOCKS5 не принял логин или пароль."));
        }
    } else if method[1] != 0 {
        return Err(invalid_data("SOCKS5 выбрал неподдерживаемый метод авторизации."));
    }

    stream.write_all(&[5, 1, 0]).await?;
    if let Ok(address) = host.parse::<IpAddr>() {
        match address {
            IpAddr::V4(address) => {
                stream.write_all(&[1]).await?;
                stream.write_all(&address.octets()).await?;
            }
            IpAddr::V6(address) => {
                stream.write_all(&[4]).await?;
                stream.write_all(&address.octets()).await?;
            }
        }
    } else {
        let domain = host.as_bytes();
        if domain.len() > 255 {
            return Err(invalid_data("Имя хоста слишком длинное для SOCKS5."));
        }
        stream.write_all(&[3, domain.len() as u8]).await?;
        stream.write_all(domain).await?;
    }
    stream.write_all(&port.to_be_bytes()).await?;

    let mut response = [0u8; 4];
    stream.read_exact(&mut response).await?;
    if response[0] != 5 || response[1] != 0 {
        return Err(invalid_data(format!(
            "SOCKS5 не смог подключиться к адресу назначения: код {}.",
            response[1]
        )));
    }

    match response[3] {
        1 => {
            let mut address = [0u8; 4];
            stream.read_exact(&mut address).await?;
        }
        3 => {
            let length = stream.read_u8().await? as usize;
            let mut address = vec![0u8; length];
            stream.read_exact(&mut address).await?;
        }
        4 => {
            let mut address = [0u8; 16];
            stream.read_exact(&mut address).await?;
        }
        _ => return Err(invalid_data("SOCKS5 вернул неизвестный тип адреса.")),
    }
    let mut bound_port = [0u8; 2];
    stream.read_exact(&mut bound_port).await?;
    Ok(())
}

fn add_http_proxy_auth(head: &str, settings: &ProxySettings) -> String {
    let mut lines = head
        .trim_end_matches("\r\n\r\n")
        .split("\r\n")
        .filter(|line| !line.to_ascii_lowercase().starts_with("proxy-authorization:"))
        .map(str::to_string)
        .collect::<Vec<_>>();
    if let Some(auth) = proxy_auth_header(settings) {
        lines.push(auth.trim_end().to_string());
    }
    format!("{}\r\n\r\n", lines.join("\r\n"))
}

fn make_origin_request(head: &str, url: &Url) -> String {
    let mut lines = head.trim_end_matches("\r\n\r\n").split("\r\n");
    let first = lines.next().unwrap_or_default();
    let parts = first.split_whitespace().collect::<Vec<_>>();
    let method = parts.first().copied().unwrap_or("GET");
    let version = parts.get(2).copied().unwrap_or("HTTP/1.1");
    let mut path = url.path().to_string();
    if path.is_empty() {
        path.push('/');
    }
    if let Some(query) = url.query() {
        path.push('?');
        path.push_str(query);
    }
    let mut output = format!("{method} {path} {version}\r\n");
    for line in lines {
        if !line.to_ascii_lowercase().starts_with("proxy-authorization:")
            && !line.to_ascii_lowercase().starts_with("proxy-connection:")
        {
            output.push_str(line);
            output.push_str("\r\n");
        }
    }
    output.push_str("\r\n");
    output
}

async fn process_proxy_client(
    client: &mut TcpStream,
    settings: &ProxySettings,
) -> io::Result<()> {
    let request_head = read_http_head(client).await?;
    let request_text = String::from_utf8_lossy(&request_head).to_string();
    let first_line = request_text.lines().next().unwrap_or_default();
    let parts = first_line.split_whitespace().collect::<Vec<_>>();
    if parts.len() < 2 {
        return Err(invalid_data("Некорректный HTTP-запрос."));
    }

    let method = parts[0];
    let target = parts[1];
    let port = settings
        .port
        .trim()
        .parse::<u16>()
        .map_err(|error| invalid_data(error.to_string()))?;

    if method.eq_ignore_ascii_case("CONNECT") {
        let (host, destination_port) = authority_parts(target)?;
        let mut upstream = TcpStream::connect((settings.host.trim(), port)).await?;
        if settings.protocol.eq_ignore_ascii_case("HTTP") {
            let mut connect_request = format!(
                "CONNECT {target} HTTP/1.1\r\nHost: {target}\r\nProxy-Connection: Keep-Alive\r\n"
            );
            if let Some(auth) = proxy_auth_header(settings) {
                connect_request.push_str(&auth);
            }
            connect_request.push_str("\r\n");
            upstream.write_all(connect_request.as_bytes()).await?;
            let response = read_http_head(&mut upstream).await?;
            if status_code(&response) != Some(200) {
                client.write_all(&response).await?;
                return Ok(());
            }
        } else {
            socks5_connect(&mut upstream, settings, &host, destination_port).await?;
        }
        client
            .write_all(b"HTTP/1.1 200 Connection Established\r\n\r\n")
            .await?;
        tokio::io::copy_bidirectional(client, &mut upstream).await?;
        return Ok(());
    }

    let url = Url::parse(target).map_err(|error| invalid_data(error.to_string()))?;
    let host = url
        .host_str()
        .ok_or_else(|| invalid_data("Не удалось определить хост HTTP-запроса."))?
        .to_string();
    let destination_port = url.port_or_known_default().unwrap_or(80);
    let mut upstream = TcpStream::connect((settings.host.trim(), port)).await?;

    if settings.protocol.eq_ignore_ascii_case("HTTP") {
        let forwarded = add_http_proxy_auth(&request_text, settings);
        upstream.write_all(forwarded.as_bytes()).await?;
    } else {
        socks5_connect(&mut upstream, settings, &host, destination_port).await?;
        let forwarded = make_origin_request(&request_text, &url);
        upstream.write_all(forwarded.as_bytes()).await?;
    }

    tokio::io::copy_bidirectional(client, &mut upstream).await?;
    Ok(())
}

async fn handle_proxy_client(mut client: TcpStream, settings: ProxySettings) {
    if process_proxy_client(&mut client, &settings).await.is_err() {
        let _ = client
            .write_all(b"HTTP/1.1 502 Bad Gateway\r\nConnection: close\r\nContent-Length: 0\r\n\r\n")
            .await;
    }
}

fn stop_proxy_bridge(state: &AppState) {
    if let Ok(mut current) = state.proxy_cancel.lock() {
        if let Some(sender) = current.take() {
            let _ = sender.send(true);
        }
    }
}

async fn start_proxy_bridge(
    state: &AppState,
    settings: ProxySettings,
) -> Result<u16, String> {
    stop_proxy_bridge(state);
    let listener = TcpListener::bind("127.0.0.1:0")
        .await
        .map_err(|error| error.to_string())?;
    let port = listener
        .local_addr()
        .map_err(|error| error.to_string())?
        .port();
    let (sender, mut receiver) = watch::channel(false);
    if let Ok(mut current) = state.proxy_cancel.lock() {
        *current = Some(sender);
    }
    tokio::spawn(async move {
        loop {
            tokio::select! {
                changed = receiver.changed() => {
                    if changed.is_err() || *receiver.borrow() {
                        break;
                    }
                }
                accepted = listener.accept() => {
                    if let Ok((client, _)) = accepted {
                        let settings = settings.clone();
                        tokio::spawn(async move {
                            handle_proxy_client(client, settings).await;
                        });
                    }
                }
            }
        }
    });
    Ok(port)
}

#[tauri::command]
async fn open_chatgpt(
    settings: ProxySettings,
    app: tauri::AppHandle,
    state: State<'_, AppState>,
) -> Result<(), String> {
    validate_settings(&settings)?;
    save_settings_to_disk(&state, &settings)?;

    if let Some(existing) = app.get_webview_window("chat") {
        existing.close().map_err(|error| error.to_string())?;
        tokio::time::sleep(Duration::from_millis(350)).await;
    }

    let proxy_port = if settings.enabled {
        Some(start_proxy_bridge(&state, settings.clone()).await?)
    } else {
        stop_proxy_bridge(&state);
        None
    };

    let cache_dir = state.cache_dir.clone();
    let navigation_app = app.clone();
    let mut builder = WebviewWindowBuilder::new(
        &app,
        "chat",
        tauri::utils::config::WebviewUrl::External(
            "https://chatgpt.com"
                .parse()
                .map_err(|error: url::ParseError| error.to_string())?,
        ),
    )
    .title("ChatGPT")
    .inner_size(1280.0, 820.0)
    .min_inner_size(760.0, 560.0)
    .center()
    .resizable(true)
    .decorations(true)
    .theme(Some(Theme::Dark))
    .user_agent(USER_AGENT)
    .data_directory(cache_dir)
    .initialization_script(RETURN_BUTTON_SCRIPT)
    .on_navigation(move |url| {
        if url.host_str() == Some("chatgpt-desktop.invalid") {
            if let Some(chat) = navigation_app.get_webview_window("chat") {
                let _ = chat.hide();
            }
            if let Some(launcher) = navigation_app.get_webview_window("launcher") {
                let _ = launcher.show();
                let _ = launcher.set_focus();
            }
            false
        } else {
            true
        }
    })
    .on_new_window(|_, _| NewWindowResponse::Allow);

    if let Some(port) = proxy_port {
        let proxy_url = Url::parse(&format!("http://127.0.0.1:{port}"))
            .map_err(|error| error.to_string())?;
        builder = builder.proxy_url(proxy_url);
    }

    builder.build().map_err(|error| error.to_string())?;

    if let Some(launcher) = app.get_webview_window("launcher") {
        launcher.hide().map_err(|error| error.to_string())?;
    }
    Ok(())
}

fn main() {
    tauri::Builder::default()
        .invoke_handler(tauri::generate_handler![
            load_proxy_settings,
            save_proxy_settings,
            test_proxy,
            open_chatgpt
        ])
        .setup(|app| {
            let executable = std::env::current_exe()?;
            let application_directory = executable.parent().ok_or_else(|| {
                io::Error::other("Unable to determine the application directory")
            })?;
            let cache_dir = application_directory.join("cache");
            std::fs::create_dir_all(&cache_dir)?;

            app.manage(AppState {
                cache_dir: cache_dir.clone(),
                proxy_cancel: Mutex::new(None),
            });

            let launcher_data = cache_dir.join("launcher-profile");
            std::fs::create_dir_all(&launcher_data)?;

            WebviewWindowBuilder::new(
                app,
                "launcher",
                tauri::utils::config::WebviewUrl::App("index.html".into()),
            )
            .title("ChatGPT Desktop")
            .inner_size(760.0, 820.0)
            .min_inner_size(620.0, 680.0)
            .center()
            .resizable(true)
            .decorations(true)
            .theme(Some(Theme::Dark))
            .data_directory(launcher_data)
            .build()?;

            Ok(())
        })
        .run(tauri::generate_context!())
        .expect("Unable to start ChatGPT Desktop");
}
