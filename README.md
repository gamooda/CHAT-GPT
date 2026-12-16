# ChatGPT Desktop v0.1.1

A portable Windows desktop wrapper for https://chatgpt.com built with Rust and Tauri v2.

## Features

- Opens ChatGPT directly in a native Windows WebView2 window.
- Uses the current Chrome Windows user-agent string configured at build time.
- Allows WebView2 popup windows through the default new-window handler.
- Stores the WebView2 profile, cookies, local storage, and cache in the `cache` directory beside the executable.
- Uses the native Windows title bar and dark window theme.
- Optimized release profile with size-focused settings.

## Portable build

Extract `ChatGPT.Desktop.zip` to a writable folder and run `ChatGPT.Desktop.exe`. Keep the `cache` directory beside the executable. The folder is populated on first launch and stores the signed-in session for subsequent launches.

The WebView2 Runtime is required. Current Windows 10 and Windows 11 installations commonly include it or can install it through the Microsoft Edge WebView2 Runtime installer.

## Build

```powershell
rustup target add x86_64-pc-windows-msvc
cargo build --release --target x86_64-pc-windows-msvc
```

## Google sign-in limitation

Google's OAuth policy prohibits sending authorization requests through embedded user-agents controlled by an application. A Chrome-style user-agent does not change the fact that Tauri WebView2 is an embedded user-agent. Google sign-in may therefore show a disallowed-useragent error. This behavior is controlled by Google and cannot be reliably fixed by changing the user-agent or enabling popups.

## Release

Pushing to `main` runs the Windows x64 build and publishes `ChatGPT.Desktop.zip` to the `v0.1.1` GitHub Release.
