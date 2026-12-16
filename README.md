# ChatGPT Desktop v0.1.2

A portable Windows desktop app for ChatGPT built with Rust and Tauri v2.

## Features

- Opens a local dark launcher before starting ChatGPT.
- Supports direct connection or an HTTP and SOCKS5 upstream proxy.
- Supports proxy username and password authentication through a local forwarding bridge.
- Saves proxy settings to `cache/proxy.json`.
- Tests the actual connection, measures response time, resolves public IP location and checks ChatGPT availability.
- Opens ChatGPT in a separate native WebView2 window.
- Keeps the ChatGPT WebView2 profile in the `cache` directory beside the executable.
- Includes a floating button in the ChatGPT window to return to proxy settings.
- Allows popup windows and redirects.
- Uses the native Windows title bar and dark window theme.
- Uses size-optimized release settings.

## Portable build

Extract `ChatGPT.Desktop.zip` to a writable folder and run `ChatGPT.Desktop.exe`. Keep the `cache` directory beside the executable. It stores proxy settings and the WebView2 profile.

The proxy configuration is written as JSON to `cache/proxy.json`. When proxy authentication is configured, the username and password are stored in that local file in plain text. Protect the folder accordingly.

The WebView2 Runtime is required.

## Build

```powershell
rustup target add x86_64-pc-windows-msvc
cargo build --release --target x86_64-pc-windows-msvc
```

## Google sign-in limitation

Google may prohibit OAuth in embedded user-agents controlled by applications. A Chrome-style user-agent, popup support and cookies do not guarantee that Google sign-in will be allowed inside WebView2.

## Release

Pushing to `main` runs the Windows x64 build and publishes `ChatGPT.Desktop.zip` to the `v0.1.2` GitHub Release.
