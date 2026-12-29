import base64
import concurrent.futures
import gc
import hashlib
import hmac
import json
import os
import re
import shutil
import socket
import subprocess
import time
import urllib.error
import urllib.parse
import urllib.request
import uuid
import zlib
from urllib.parse import unquote, urlparse

try:
    from cryptography.hazmat.primitives.ciphers.aead import AESGCM
except ImportError:
    subprocess.check_call(["python3", "-m", "pip", "install", "-q", "cryptography"])
    from cryptography.hazmat.primitives.ciphers.aead import AESGCM

url = (INPUTS.get("url") or "").strip()
custom_title = (INPUTS.get("title") or "").strip()
dest = (INPUTS.get("destination") or "/MyDrive/Movies").strip()
save_target = (INPUTS.get("save_target") or "Google Drive (Encrypted)").strip()
extract_archives = str(INPUTS.get("extract_archives", "true")).lower() != "false"

save_to_phone = "phone" in save_target.lower()
explicit_no_enc = ("no encryption" in save_target.lower()) or ("plain" in save_target.lower()) or ("unencrypted" in save_target.lower())
explicit_enc = "encrypted" in save_target.lower()
if save_to_phone or explicit_no_enc:
    encrypt = False
elif explicit_enc:
    encrypt = True
else:
    encrypt = str(INPUTS.get("encrypt", "true")).lower() != "false"

if not url:
    _evt({"type": "failed", "error": "Movie or Archive URL is required"})
    raise SystemExit(1)

if not save_to_phone and not DRIVE_TOKEN:
    _evt({"type": "failed", "error": "drive.file permission / Google Drive OAuth token required"})
    raise SystemExit(1)

master_key = None
if encrypt:
    if not ADDON_SECRET:
        _evt({"type": "failed", "error": "Set your Movie Vault Passphrase (secrets.vault) or switch to Google Drive (No Encryption)."})
        raise SystemExit(1)
    master_key = hashlib.pbkdf2_hmac(
        "sha256",
        ADDON_SECRET.encode("utf-8"),
        b"ColabMovieVaultV1-Salt",
        100_000,
        dklen=32,
    )

VIDEO_EXTS = {"mp4", "mkv", "avi", "mov", "webm", "m4v", "ts"}
SUB_EXTS = {"srt", "vtt", "ass", "ssa"}
KNOWN_EXTS = VIDEO_EXTS | {"zip", "rar", "7z", "tar", "gz"}


def _nat_key(s):
    return [int(x) if x.isdigit() else x.lower() for x in re.split(r"(\d+)", s)]


def _clean_label(name):
    s = re.sub(r"[._]+", " ", name).strip(" -.")
    return re.sub(r"\s+", " ", s) or name


def _sanitize_name(name):
    name = name.replace("\\", "/").split("/")[-1]
    return re.sub(r'[<>:"/\\|?*\x00-\x1f]', "_", name).strip(". ")


def _parse_media_info(fname, forced_series=None):
    stem = os.path.splitext(os.path.basename(fname))[0]
    ext = os.path.splitext(fname)[1].lstrip(".").lower() or "mp4"
    m_se = re.search(r"(?i)(.*?)\bS(\d{1,2})[ ._-]?E(\d{1,3})\b(.*)", stem)
    m_nx = re.search(r"(?i)(.*?)\b(\d{1,2})x(\d{1,3})\b(.*)", stem)
    m_ep = re.search(r"(?i)(.*?)\b(?:Ep(?:isode)?)[ ._ -]*(\d{1,3})\b(.*)", stem)
    m_e_only = re.search(r"(?i)(.*?)\bE(\d{1,3})\b(.*)", stem)
    m_anime = re.search(r"(.*?)\s+-\s+(\d{1,4})(?:\s*(?:v\d|\[|\(|1080p|720p|480p|2160p|$))", stem)
    if m_se:
        s_raw = _clean_label(m_se.group(1))
        sn, en = int(m_se.group(2)), int(m_se.group(3))
        tail = _clean_label(m_se.group(4))
        return forced_series or s_raw or stem, sn, en, (f"E{en:02d} • {tail}" if tail else f"S{sn:02d}E{en:02d}"), ext
    if m_nx:
        s_raw = _clean_label(m_nx.group(1))
        sn, en = int(m_nx.group(2)), int(m_nx.group(3))
        tail = _clean_label(m_nx.group(4))
        return forced_series or s_raw or stem, sn, en, (f"E{en:02d} • {tail}" if tail else f"S{sn:02d}E{en:02d}"), ext
    if m_ep:
        return forced_series or _clean_label(m_ep.group(1)) or "Series", 1, int(m_ep.group(2)), f"Episode {int(m_ep.group(2)):02d}", ext
    if m_e_only and m_e_only.group(1).strip():
        return forced_series or _clean_label(m_e_only.group(1)) or "Series", 1, int(m_e_only.group(2)), f"Episode {int(m_e_only.group(2)):02d}", ext
    if m_anime and not re.fullmatch(r"(?:19|20)\d{2}", m_anime.group(2)):
        s_raw = _clean_label(re.sub(r"^\[[^\]]+\]\s*", "", m_anime.group(1)))
        return forced_series or s_raw or "Anime Series", 1, int(m_anime.group(2)), f"Episode {int(m_anime.group(2)):02d}", ext
    return forced_series, None, None, _clean_label(stem), ext


def _retry_urlopen(req, timeout=60, retries=3):
    last_err = None
    for attempt in range(retries):
        try:
            return urllib.request.urlopen(req, timeout=timeout)
        except Exception as e:
            last_err = e
            if attempt < retries - 1:
                time.sleep(1.5 * (attempt + 1))
    raise last_err


def _ensure_drive_folder(folder_name):
    q = urllib.parse.quote(f"name='{folder_name}' and mimeType='application/vnd.google-apps.folder' and trashed=false")
    req = urllib.request.Request(
        f"https://www.googleapis.com/drive/v3/files?q={q}&fields=files(id,name)",
        headers={"Authorization": f"Bearer {DRIVE_TOKEN}"}
    )
    with _retry_urlopen(req, timeout=20) as r:
        folders = json.loads(r.read().decode()).get("files", [])
    if folders:
        return folders[0]["id"]
    mk = urllib.request.Request(
        "https://www.googleapis.com/drive/v3/files",
        data=json.dumps({"name": folder_name, "mimeType": "application/vnd.google-apps.folder"}).encode(),
        headers={"Authorization": f"Bearer {DRIVE_TOKEN}", "Content-Type": "application/json"},
        method="POST"
    )
    with _retry_urlopen(mk, timeout=20) as r:
        return json.loads(r.read().decode())["id"]


def _resumable_upload(local_path, remote_name, parent_id, label_msg, display_name=None):
    fsize = os.path.getsize(local_path)
    disp_fn = display_name or remote_name
    init = urllib.request.Request(
        "https://www.googleapis.com/upload/drive/v3/files?uploadType=resumable",
        data=json.dumps({"name": remote_name, "parents": [parent_id]}).encode(),
        headers={
            "Authorization": f"Bearer {DRIVE_TOKEN}",
            "Content-Type": "application/json; charset=UTF-8",
            "X-Upload-Content-Length": str(fsize),
        },
        method="POST"
    )
    with _retry_urlopen(init, timeout=30) as r:
        upload_uri = r.headers["Location"]
    chunk_size = 32 * 1024 * 1024
    sent = 0
    resp_body = b"{}"
    t_start = time.time()
    with open(local_path, "rb") as f:
        while sent < fsize:
            f.seek(sent)
            chunk = f.read(chunk_size)
            if not chunk:
                break
            end = sent + len(chunk) - 1
            put = urllib.request.Request(
                upload_uri,
                data=chunk,
                headers={"Content-Length": str(len(chunk)), "Content-Range": f"bytes {sent}-{end}/{fsize}"},
                method="PUT"
            )
            try:
                with _retry_urlopen(put, timeout=180) as r:
                    resp_body = r.read()
                sent += len(chunk)
            except urllib.error.HTTPError as he:
                if he.code == 308:
                    rng = he.headers.get("Range", "")
                    sent = (int(rng.split("-")[-1]) + 1) if "-" in rng else (sent + len(chunk))
                else:
                    raise
            elapsed = max(0.05, time.time() - t_start)
            cur = min(sent, fsize)
            spd = int(cur / elapsed)
            eta = int(max(0, fsize - cur) / spd) if spd > 0 else 0
            _evt({
                "type": "progress",
                "filename": disp_fn,
                "totalBytes": fsize,
                "completedBytes": cur,
                "speedBytesPerSecond": spd,
                "etaSeconds": eta,
                "message": f"{label_msg} ({round(cur * 100 / max(1, fsize), 1)}%)..."
            })
    return json.loads(resp_body.decode() or "{}")


def _encrypt_vault_file(src_path, dst_path, disp_label):
    plain_size = os.path.getsize(src_path)
    chunk_size = 4 * 1024 * 1024
    file_salt = os.urandom(16)
    base_nonce = os.urandom(12)
    file_key = hmac.new(master_key, b"CVAULT-FILE:" + file_salt, hashlib.sha256).digest()
    aes = AESGCM(file_key)
    header = b"CVAULT01" + chunk_size.to_bytes(4, "big") + file_salt + base_nonce + plain_size.to_bytes(8, "big") + (b"\x00" * 16)

    def _enc_one(args):
        c_idx, raw_blk = args
        nb = bytearray(base_nonce)
        ib = c_idx.to_bytes(8, "big")
        for k in range(8):
            nb[4 + k] ^= ib[k]
        return aes.encrypt(bytes(nb), raw_blk, file_salt + ib)

    done, idx = 0, 0
    t_start = time.time()
    workers = min(4, os.cpu_count() or 2)
    with open(src_path, "rb") as fin, open(dst_path, "wb") as fout, concurrent.futures.ThreadPoolExecutor(max_workers=workers) as ex:
        fout.write(header)
        while True:
            batch = []
            for _ in range(workers):
                blk = fin.read(chunk_size)
                if not blk:
                    break
                batch.append((idx, blk))
                idx += 1
            if not batch:
                break
            enc_blocks = list(ex.map(_enc_one, batch))
            for (_, raw_blk), ct in zip(batch, enc_blocks):
                fout.write(ct)
                done += len(raw_blk)
            elapsed = max(0.05, time.time() - t_start)
            spd = int(done / elapsed)
            eta = int(max(0, plain_size - done) / spd) if spd > 0 else 0
            _evt({
                "type": "progress",
                "filename": disp_label,
                "totalBytes": plain_size,
                "completedBytes": done,
                "speedBytesPerSecond": spd,
                "etaSeconds": eta,
                "message": f"Encrypting ({round(done * 100 / max(1, plain_size), 1)}%)..."
            })
    return plain_size


def _extract_embedded_subs(vpath, tmp_dir, sub_files, forced_series, total_eps, label_name):
    out_subs = []
    text_codecs = {"subrip", "srt", "ass", "ssa", "mov_text", "webvtt", "text", "sami", "realtext"}
    try:
        pr = subprocess.run(
            ["ffprobe", "-v", "error", "-select_streams", "s", "-show_entries", "stream=index,codec_name:stream_tags=language,title", "-print_format", "json", vpath],
            capture_output=True, text=True, timeout=20
        )
        streams = json.loads(pr.stdout).get("streams", []) if (pr.returncode == 0 and pr.stdout.strip()) else []
        extractable = [(si, st) for si, st in enumerate(streams) if (st.get("codec_name") or "").lower() in text_codecs][:8]
        if extractable:
            _evt({"type": "log", "level": "info", "message": f"Extracting {len(extractable)} subtitle track(s)..."})
            sub_tmp = os.path.join(tmp_dir, f"subs_{uuid.uuid4().hex[:8]}")
            os.makedirs(sub_tmp, exist_ok=True)
            try:
                cmd = ["ffmpeg", "-y", "-loglevel", "error", "-i", vpath, "-vn", "-an"]
                for si, _ in extractable:
                    cmd += ["-map", f"0:s:{si}", "-f", "webvtt", os.path.join(sub_tmp, f"s_{si}.vtt")]
                sr = subprocess.run(cmd, capture_output=True, timeout=45)
                if sr.returncode == 0:
                    tot_b64 = 0
                    for si, st in extractable:
                        vp = os.path.join(sub_tmp, f"s_{si}.vtt")
                        if os.path.exists(vp) and os.path.getsize(vp) > 0:
                            gz_b64 = base64.b64encode(zlib.compress(open(vp, "rb").read(), 9)).decode("ascii")
                            if tot_b64 + len(gz_b64) > 500000:
                                break
                            tot_b64 += len(gz_b64)
                            tags = st.get("tags") or {}
                            out_subs.append({
                                "index": si,
                                "language": (tags.get("language") or "und"),
                                "title": (tags.get("title") or tags.get("language") or f"Track {si + 1}"),
                                "codec": (st.get("codec_name") or "subrip"),
                                "vttGzipBase64": gz_b64,
                            })
            finally:
                shutil.rmtree(sub_tmp, ignore_errors=True)
    except Exception:
        pass
    return out_subs


url_leaf = _sanitize_name(unquote(os.path.basename(urlparse(url).path)))
has_ext = os.path.splitext(url_leaf)[1].lstrip(".").lower() in KNOWN_EXTS
raw_name = url_leaf if has_ext else ""
tmp_dir = f"/tmp/colab_mv_{TASK_ID}"
os.makedirs(tmp_dir, exist_ok=True)
proc = None

try:
    try:
        subprocess.run(["aria2c", "--version"], capture_output=True, check=True)
    except Exception:
        _evt({"type": "log", "level": "info", "message": "Installing aria2..."})
        subprocess.run(["apt-get", "update", "-qq"], capture_output=True, check=False)
        subprocess.run(["apt-get", "install", "-y", "-qq", "aria2"], capture_output=True, check=True)

    with socket.socket(socket.AF_INET, socket.SOCK_STREAM) as s:
        s.bind(("127.0.0.1", 0))
        port = s.getsockname()[1]

    secret = f"mv_{TASK_ID}"
    rpc_url = f"http://127.0.0.1:{port}/jsonrpc"
    proc = subprocess.Popen([
        "aria2c", "--enable-rpc=true", "--rpc-listen-all=false",
        f"--rpc-listen-port={port}", f"--rpc-secret={secret}",
        "--continue=true", "--auto-file-renaming=false", "--allow-overwrite=true",
        "--max-connection-per-server=16", "--split=32", "--min-split-size=1M",
        "-d", tmp_dir
    ], stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL)

    def _rpc(method, params=None):
        body = json.dumps({"jsonrpc": "2.0", "id": "1", "method": method, "params": [f"token:{secret}"] + (params or [])}).encode()
        req = urllib.request.Request(rpc_url, data=body, headers={"Content-Type": "application/json"})
        with urllib.request.urlopen(req, timeout=15) as r:
            return json.loads(r.read().decode()).get("result")

    for _ in range(30):
        try:
            _rpc("aria2.getVersion")
            break
        except Exception:
            time.sleep(0.2)

    opts = {"dir": tmp_dir}
    if raw_name:
        opts["out"] = raw_name
    gid = _rpc("aria2.addUri", [[url], opts])

    dl_path = ""
    while True:
        st = _rpc("aria2.tellStatus", [gid, ["status", "totalLength", "completedLength", "downloadSpeed", "errorMessage", "files"]])
        tot = int(st.get("totalLength") or 0)
        comp = int(st.get("completedLength") or 0)
        spd = int(st.get("downloadSpeed") or 0)
        eta = int((tot - comp) / spd) if spd > 0 and tot > comp else 0
        files = st.get("files") or []
        if files and files[0].get("path"):
            dl_path = files[0]["path"]
            raw_name = os.path.basename(dl_path) or raw_name
        if st.get("status") == "complete":
            break
        if st.get("status") == "error":
            raise RuntimeError(st.get("errorMessage") or "aria2 download failed")
        _evt({
            "type": "progress",
            "filename": custom_title or raw_name or "Video Download",
            "totalBytes": tot,
            "completedBytes": comp,
            "speedBytesPerSecond": spd,
            "etaSeconds": eta,
            "message": "Downloading on Colab..."
        })
        time.sleep(0.5)

    try:
        _rpc("aria2.shutdown")
    except Exception:
        pass
    if proc and proc.poll() is None:
        proc.terminate()

    if not dl_path or not os.path.exists(dl_path):
        found = [os.path.join(tmp_dir, x) for x in os.listdir(tmp_dir) if os.path.isfile(os.path.join(tmp_dir, x)) and not x.endswith(".aria2")]
        if not found:
            raise RuntimeError("Downloaded file not found on Colab disk")
        dl_path = found[0]
        raw_name = os.path.basename(dl_path)

    ext_low = os.path.splitext(dl_path)[1].lstrip(".").lower()
    video_files, sub_files = [], []
    if extract_archives and ext_low in ("zip", "rar", "7z", "tar", "gz"):
        _evt({"type": "log", "level": "info", "message": f"Extracting {raw_name}..."})
        ext_dir = os.path.join(tmp_dir, "extracted")
        os.makedirs(ext_dir, exist_ok=True)
        if ext_low == "zip":
            subprocess.run(["unzip", "-o", dl_path, "-d", ext_dir], check=True, stdout=subprocess.DEVNULL)
        elif ext_low == "rar":
            if shutil.which("unrar") is None:
                subprocess.run(["apt-get", "update", "-qq"], capture_output=True, check=False)
                subprocess.run(["apt-get", "install", "-y", "-qq", "unrar"], capture_output=True, check=False)
            if shutil.which("unrar"):
                subprocess.run(["unrar", "x", "-o+", dl_path, ext_dir + "/"], check=True)
            else:
                subprocess.run(["apt-get", "install", "-y", "-qq", "p7zip-full"], capture_output=True, check=True)
                subprocess.run(["7z", "x", "-y", f"-o{ext_dir}", dl_path], check=True)
        else:
            if shutil.which("7z") is None:
                subprocess.run(["apt-get", "update", "-qq"], capture_output=True, check=False)
                subprocess.run(["apt-get", "install", "-y", "-qq", "p7zip-full"], capture_output=True, check=True)
            subprocess.run(["7z", "x", "-y", f"-o{ext_dir}", dl_path], check=True)
        os.remove(dl_path)
        for root, _, fns in os.walk(ext_dir):
            for fn in fns:
                e = os.path.splitext(fn)[1].lstrip(".").lower()
                if e in VIDEO_EXTS:
                    video_files.append(os.path.join(root, fn))
                elif e in SUB_EXTS:
                    sub_files.append(os.path.join(root, fn))
        video_files.sort(key=lambda p: _nat_key(os.path.basename(p)))
        if not video_files:
            raise RuntimeError("No video files (.mp4/.mkv/.avi) found inside archive")
    else:
        video_files = [dl_path]

    folder_name = dest.strip("/").split("/")[-1] or "Movies"
    forced_series = custom_title if (len(video_files) > 1 and custom_title) else (_clean_label(os.path.splitext(raw_name)[0]) if len(video_files) > 1 else None)
    total_eps = len(video_files)

    if save_to_phone:
        phone_abs = os.path.join(os.getcwd(), PHONE_DL_DIR)
        os.makedirs(phone_abs, exist_ok=True)
        phone_files, used = [], set()
        for i, vp in enumerate(video_files, 1):
            orig_fn = _sanitize_name(os.path.basename(vp))
            if total_eps == 1 and custom_title:
                ext = os.path.splitext(orig_fn)[1] or ".mp4"
                orig_fn = _sanitize_name(custom_title)
                if not orig_fn.lower().endswith(ext.lower()):
                    orig_fn += ext
            if not orig_fn:
                orig_fn = f"video_{i}.mp4"
            cand = orig_fn
            stem, ext2 = os.path.splitext(orig_fn)
            dup = 2
            while cand.lower() in used:
                cand = f"{stem}_{dup}{ext2}"
                dup += 1
            used.add(cand.lower())
            target = os.path.join(phone_abs, cand)
            if os.path.exists(target):
                os.remove(target)
            shutil.move(vp, target)
            phone_files.append({"relPath": f"{PHONE_DL_DIR}/{cand}", "fileName": cand, "sizeBytes": os.path.getsize(target)})
        _evt({
            "type": "ready_for_phone",
            "subfolder": "ColabVault",
            "phoneDir": PHONE_DL_DIR,
            "phoneFiles": phone_files,
            "message": f"Ready on Colab ({len(phone_files)} file(s)) — transferring to phone..."
        })
    else:
        folder_id = _ensure_drive_folder(folder_name)
        for i, vp in enumerate(video_files, 1):
            orig_fn = os.path.basename(vp)
            series, sn, en, etitle, ext = _parse_media_info(orig_fn, forced_series)
            if total_eps == 1 and custom_title:
                etitle = custom_title
            tag = f"[{i}/{total_eps}] " if total_eps > 1 else ""
            disp = f"{tag}{orig_fn}" if total_eps > 1 else (orig_fn or custom_title or raw_name)
            if encrypt:
                subs = _extract_embedded_subs(vp, tmp_dir, sub_files, forced_series, total_eps, disp)
                vw, vh = 0, 0
                try:
                    pr = subprocess.run(
                        ["ffprobe", "-v", "error", "-select_streams", "v:0", "-show_entries", "stream=width,height", "-print_format", "json", vp],
                        capture_output=True, text=True, timeout=15
                    )
                    if pr.returncode == 0 and pr.stdout.strip():
                        vs = (json.loads(pr.stdout).get("streams") or [{}])[0]
                        vw, vh = int(vs.get("width") or 0), int(vs.get("height") or 0)
                except Exception:
                    pass
                vid = uuid.uuid4().hex[:16]
                vname = f"mv_{vid}.vault"
                vlocal = os.path.join(tmp_dir, vname)
                psize = _encrypt_vault_file(vp, vlocal, disp)
                os.remove(vp)
                up_res = _resumable_upload(vlocal, vname, folder_id, f"Uploading {tag}to Drive", display_name=disp)
                os.remove(vlocal)
                meta_obj = {
                    "id": vid, "title": etitle, "originalName": orig_fn,
                    "seriesName": series, "season": sn, "episode": en,
                    "vaultFileName": vname, "vaultFileId": up_res.get("id", ""),
                    "plaintextSize": psize, "encrypted": True, "extension": ext,
                    "videoWidth": vw, "videoHeight": vh,
                    "isAnime": bool(re.search(r"(?i)(anime|subsplease|erai-raws|horriblesubs|crunchyroll)", f"{orig_fn} {raw_name} {folder_name}")),
                    "createdAt": time.time(), "subtitles": subs,
                }
                m_nonce = os.urandom(12)
                m_ct = AESGCM(master_key).encrypt(m_nonce, json.dumps(meta_obj).encode("utf-8"), None)
                m_local = os.path.join(tmp_dir, f"mv_{vid}.vmeta")
                with open(m_local, "w", encoding="utf-8") as mf:
                    mf.write("CVMETA1:" + base64.b64encode(m_nonce + m_ct).decode("ascii"))
                _resumable_upload(m_local, f"mv_{vid}.vmeta", folder_id, f"Saving {tag}vault index", display_name=disp)
                os.remove(m_local)
            else:
                _resumable_upload(vp, orig_fn, folder_id, f"Uploading {tag}{orig_fn}", display_name=disp)
                os.remove(vp)

        done_label = f"{total_eps} encrypted episodes" if (total_eps > 1 and encrypt) else (f"{total_eps} episodes" if total_eps > 1 else ("Encrypted vault saved" if encrypt else "Saved to Drive (No Encryption)"))
        _evt({
            "type": "completed",
            "filename": custom_title or raw_name,
            "outputPath": f"Google Drive/{folder_name}",
            "message": f"{done_label} in Google Drive/{folder_name}"
        })
finally:
    master_key = None
    gc.collect()
    if proc and proc.poll() is None:
        proc.terminate()
    shutil.rmtree(tmp_dir, ignore_errors=True)
