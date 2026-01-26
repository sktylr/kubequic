### examples/web/assets

This directory contains static assets downloaded from the following websites:

- [blog.google.com](https://blog.google.com/) - 26-01-2026
- [cloudflare.com](https://cloudflare.com/) - 26-01-2026
- [whatsapp.com](https://whatsapp.com/) - 26-01-2026

To avoid copyright issues and other such plagiarism related issues, the actual static assets are not committed to version control.
However, the directory structure is preserved using `.gitignore` files.

The assets are stored in a structure mimicking their representation on the internet using URL's.
The top level directory is the hostname under which the asset was downloaded and referenced, while the path beyond that is equivalent to the object's path in its URL.

To download the assets, use the [`scripts/download.py`](../scripts/download.py) script.
Note that some resources may fail to download due to missing cookies etc., these are noted after script completion.

```shell
$ cd ../scripts
$ ./download.py https://blog.google.com/ --output ../assets
```
