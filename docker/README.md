### docker

When `github.com/quic-go/quic-go` starts up, it attempts to increase the default UDP buffer size as this value is typically quite small on Linux systems.
In a Docker context, this often fails and will typically produce an error like the following:

```
2026/01/23 15:43:48.889659 failed to sufficiently increase receive buffer size (was: 208 kiB, wanted: 7168 kiB, got: 416 kiB). See https://github.com/quic-go/quic-go/wiki/UDP-Buffer-Sizes for details.
```

On MacOS, the solution to fix this is to update the buffer sizes in the Linux VM that the Docker engine runs over.
Note that this needs to be done each time the engine is restarted.

```shell
$ docker run --rm -it --privileged --pid=host justincormack/nsenter1
# Execute the following commands inside the container
sh-5.2# sysctl -w net.core.rmem_max=8388608
sh-5.2# sysctl -w net.core.rmem_default=8388608
sh-5.2# sysctl -w net.core.wmem_max=8388608
sh-5.2# sysctl -w net.core.wmem_default=8388608
# Optional verification step
sh-5.2# sysctl net.core.rmem_max
```
