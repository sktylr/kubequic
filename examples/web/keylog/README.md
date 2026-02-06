### examples/web/keylog

This directory contains the keylog file from the kubequic proxy mounted to this cluster.
Each time a new key is used during TLS, it is appended to the `keys.log` file in NSS format, which is suitable for use in Wireshark to decrypt packets for visibility.
