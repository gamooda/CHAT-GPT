#![cfg_attr(not(debug_assertions), windows_subsystem = "windows")]

use tauri::utils::config::WebviewUrl;
use tauri::webview::{NewWindowResponse, WebviewWindowBuilder};
use tauri::Theme;

const USER_AGENT: &str = "Mozilla/5.0 (Windows NT 10.0; Win64; x64) AppleWebKit/537.36 (KHTML, like Gecko) Chrome/159.0.0.0 Safari/537.36";

fn main() {
    tauri::Builder::default()
        .setup(|app| {
            let executable = std::env::current_exe()?;
            let application_directory = executable.parent().ok_or_else(|| {
                std::io::Error::other("Unable to determine the application directory")
            })?;
            let cache_directory = application_directory.join("cache");

            std::fs::create_dir_all(&cache_directory)?;

            WebviewWindowBuilder::new(
                app,
                "main",
                WebviewUrl::External("https://chatgpt.com".parse()?),
            )
            .title("ChatGPT")
            .inner_size(1280.0, 820.0)
            .min_inner_size(760.0, 560.0)
            .center()
            .resizable(true)
            .decorations(true)
            .theme(Some(Theme::Dark))
            .user_agent(USER_AGENT)
            .data_directory(cache_directory)
            .on_new_window(|_, _| NewWindowResponse::Allow)
            .build()?;

            Ok(())
        })
        .run(tauri::generate_context!())
        .expect("Unable to start ChatGPT Desktop");
}
