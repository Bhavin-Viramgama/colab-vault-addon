# Colab Vault Movies Addon (Community Example)

A two-part **Community Addon** for **Colab Template Launcher**, demonstrating how community developers can extend the open-source launcher with both Colab task templates and native addon capabilities:

1. **Part 1 — Movie & Series Vault Downloader (`movie-downloader`)**: Adds an interactive form template under **Templates** to download videos/archives and optionally encrypt them into 4 MB AES-256-GCM blocks in Google Drive.
2. **Part 2 — Stream Movies (`media_stream` capability)**: Activates the Stremio-style catalog grid, series/episode detail screen, ExoPlayer + VLC HLS streamer, and watch progress tracking inside **Colab Launcher**, optionally pinned right on the bottom navigation bar.

## Installation
1. Open **Colab Launcher** → **Templates** → tap **Addons (+)**.
2. Paste your GitHub repo (`owner/repo`), paste the raw URL to `addon.json`, or import `addon.json` from local storage.
