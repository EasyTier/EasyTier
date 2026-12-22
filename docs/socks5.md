# SOCKS5 listener authentication

To limit the listener to the local machine and require a username and password,
set `socks5_proxy` at the top level of the `easytier-core` TOML file:

```toml
socks5_proxy = "socks5://alice:change-me@127.0.0.1:10001"
```

The `socks5://` prefix is optional. Specify one IP address and port. Enclose
IPv6 addresses in brackets, e.g. `[::1]:10001`. Percent-encode reserved
characters in credentials: the password `p@ss:word` becomes `p%40ss%3Aword`.
Each field must contain 1 to 255 UTF-8 bytes after decoding.

With credentials configured, clients must negotiate username/password
authentication (RFC 1929) before sending a request. Previous versions ignored
credentials in the URL. RFC 1929 sends credentials in cleartext, so prefer
loopback or a protected connection and restrict access to the config file.

For an anonymous listener on loopback, omit the entire credential pair:

```toml
socks5_proxy = "socks5://127.0.0.1:10001"
```

The port-only `--socks5 10001` option still selects an anonymous listener on
`0.0.0.0:10001`. Do not override an authenticated TOML listener with this option
or `ET_SOCKS5`.

The management API carries the full URL in `NetworkConfig.socks5_proxy`.
Treat this field as a secret. Editing the port changes only the port; turning
SOCKS5 off disables the listener. Configure the address and credentials in TOML.
Older editors that discard the URL can regenerate an anonymous listener on all
interfaces. Use a matching client and core when editing these configurations.
