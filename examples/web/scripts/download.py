#! /usr/bin/env python3

import os
from collections import deque
import sys
import threading
import logging
import argparse
import urllib.parse
import urllib.request
import re
from html.parser import HTMLParser
from concurrent.futures import ThreadPoolExecutor, Future, wait, FIRST_COMPLETED
from typing import Tuple, List, Set

MAX_WORKERS = 6
TIMEOUT = 15
USER_AGENT = "kubequic-example/0.1"

logging.basicConfig(format="%(asctime)s [%(levelname)s] %(message)s")
logger = logging.getLogger()
logger.setLevel(logging.INFO)


class AssetHTMLParser(HTMLParser):
    def __init__(self) -> None:
        super().__init__()
        self.assets: List[str | None] = []

    def handle_starttag(self, tag: str, attrs: List[Tuple[str, str | None]]):
        elems = dict(attrs)
        if tag == "script" and "src" in elems:
            self.assets.append(elems["src"])
        elif tag == "link" and "href" in elems:
            rel = elems.get("rel", "")
            if not rel or "stylesheet" in rel or "preload" in rel or "modulepreload" in rel:
                self.assets.append(elems["href"])
        elif tag == "img":
            if "src" in elems:
                self.assets.append(elems["src"])
            if "srcset" in elems:
                groups = elems["srcset"].split(", ")
                self.assets.extend([g.split(" ")[0] for g in groups])
        elif tag in ("video", "audio") and "src" in elems:
            self.assets.append(elems["src"])
        elif tag == "source" and "src" in elems:
            self.assets.append(elems["src"])


def safe_filename(url: str) -> str:
    parsed = urllib.parse.urlparse(url)
    path = parsed.path
    if not path or path.endswith("/"):
        path = path + "index.html"
    return path.lstrip("/")


def url_to_filepath(url: str, output_root: str) -> str:
    parsed = urllib.parse.urlparse(url)
    host = parsed.netloc
    path = parsed.path
    if not path or path.endswith("/"):
        path = path + "index.html"
    path = path.lstrip("/")
    return os.path.join(output_root, host, path)


def ensure_parent_dir(filepath: str):
    os.makedirs(os.path.dirname(filepath), exist_ok=True)


def normalise_url(url: str, path: str) -> str:
    return urllib.parse.urljoin(url, path)


def download_url(url: str) -> Tuple[bytes, str]:
    req = urllib.request.Request(
        url,
        headers={"User-Agent": USER_AGENT},
    )
    with urllib.request.urlopen(req, timeout=TIMEOUT) as resp:
        return resp.read(), resp.headers.get_content_type()


def extract_css_assets(css_text: str) -> List[str]:
    assets = []
    for match in re.findall(r'url\(\s*["\']?(.*?)["\']?\s*\)', css_text, re.IGNORECASE):
        assets.append(match)
    for match in re.findall(r'@import\s+["\'](.*?)["\']', css_text, re.IGNORECASE):
        assets.append(match)
    return [a.strip() for a in assets if not a.startswith("data:")]


def extract_js_assets(js_text: str) -> List[str]:
    assets = []
    for match in re.findall(r'import\s+.*?\s+from\s+["\'](.*?)["\']', js_text):
        assets.append(match)
    for match in re.findall(r'import\(\s*["\'](.*?)["\']\s*\)', js_text):
        assets.append(match)
    for match in re.findall(r'require\(\s*["\'](.*?)["\']\s*\)', js_text):
        assets.append(match)
    return assets


class Downloader:
    def __init__(self, base_url: str, output_dir: str) -> None:
        self.base_url = base_url
        self.output_dir = output_dir
        self.downloaded: Set[str] = set()
        self.downloaded_lock = threading.Lock()
        self.failed: Set[str] = set()
        self.failed_lock = threading.Lock()

    def should_download(self, url: str) -> bool:
        with self.downloaded_lock:
            if url in self.downloaded:
                return False
            self.downloaded.add(url)
            return True

    def save_file(self, url: str, content: bytes):
        filepath = url_to_filepath(url, self.output_dir)
        ensure_parent_dir(filepath)

        with open(filepath, "wb") as f:
            f.write(content)

        logger.info("Saved: %s", filepath)

    def process_url(self, url: str) -> List[str]:
        if not self.should_download(url):
            return []

        try:
            logger.info("Downloading: %s", url)

            content, content_type = download_url(url)
            self.save_file(url, content)

            new_assets = []
            if content_type == "text/html":
                parser = AssetHTMLParser()
                parser.feed(content.decode(errors="ignore"))
                new_assets = parser.assets
            elif content_type == "text/css":
                css_text = content.decode(errors="ignore")
                new_assets = extract_css_assets(css_text)
            elif content_type in ("application/javascript", "text/javascript"):
                js_text = content.decode(errors="ignore")
                new_assets = extract_js_assets(js_text)

            return [normalise_url(url, asset) for asset in new_assets]
        except Exception as e:
            logger.error("Failed: %s (%s)", url, e)
            with self.failed_lock:
                self.failed.add(url)
            return []


def parse_args() -> argparse.Namespace:
    parser = argparse.ArgumentParser(
        description="Recursively download HTML and referenced assets from a web page."
    )
    parser.add_argument("url", help="URL of the page to download")
    parser.add_argument("-o", "--output", help="Output directory (default: ./out)", default="out")
    parser.add_argument("-w", "--workers", type=int, default=MAX_WORKERS,
                        help=f"Number of concurrent workers (default: {MAX_WORKERS})")

    args = parser.parse_args()

    parsed = urllib.parse.urlparse(args.url)
    host = parsed.netloc

    if not host:
        logger.error("Invalid URL: %s", args.url)
        sys.exit(1)

    return args


def main():
    args = parse_args()

    os.makedirs(args.output, exist_ok=True)
    logger.info("Base URL: %s", args.url)
    logger.info("Output directory: %s", args.output)
    logger.info("Workers: %d", args.workers)

    downloader = Downloader(args.url, args.output)
    with ThreadPoolExecutor(max_workers=args.workers) as executor:
        queue = deque([args.url])
        futures: Set[Future] = set()
        while queue or futures:
            while queue and len(futures) < args.workers:
                url = queue.popleft()
                futures.add(executor.submit(downloader.process_url, url))

            done, futures = wait(futures, return_when=FIRST_COMPLETED)
            for future in done:
                new_urls = future.result()
                queue.extend(new_urls)

    # We can access without the lock here since we know all threads have
    # completed.
    logger.info("Done. Downloaded %d files.", len(downloader.downloaded) - len(downloader.failed))
    if downloader.failed:
        logger.warning("Failed to retrieve objects:")
        for url in downloader.failed:
            logger.warning("- %s", url)


if __name__ == "__main__":
    main()
