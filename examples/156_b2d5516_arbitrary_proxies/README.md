# Step 156 — "add support for arbitrary proxies" (Conduit `b2d5516`)

Source: [`timokoesters/conduit@b2d5516`](https://github.com/timokoesters/conduit/commit/b2d5516) (2021-07-01)

## What changed vs step 155

| Rust change | C++ translation |
|---|---|
| **`Config::proxy` + `ProxyConfig` (None / Global / ByDomain)** | **Implemented** — `src/proxy.{hpp,cpp}`: `ProxyUrl` parsing, `WildCardedDomain` (`*`, `*.suffix`, exact) with upstream `more_specific_than`, `PartialProxyConfig::for_url` include/exclude resolution, `ProxyConfig::parse` |
| **reqwest client honors the proxy for federation traffic** | **Implemented** — `federation::apply_proxy(Data&, client, destination)` called in `send_request` and `request_well_known`; `Data::set_proxy_config` / `proxy_config()` |
| **TOML config `proxy = ...`** | **Adapted** — no TOML layer in this port: `--proxy <spec>` / `CONDUIT_PROXY` env (documented shapes in `proxy.hpp`) |

## Implementation details

1. `src/proxy.hpp` — accepted shapes: `none`/empty → None; `http://host:port` → Global; `{"global":"..."}` → Global; `{"by_domain":[...]}` or a bare rule array → ByDomain.
2. `src/data.hpp` — `proxy_config_` member (default None) with setter/getter.
3. `src/server_server.cpp` — `apply_proxy` helper; both `httplib::SSLClient` sites (well-known + federation send) apply the matching proxy.
4. `src/main.cpp` — `--proxy` flag wins over `CONDUIT_PROXY`; parsed once at startup.
5. Transport note: cpp-httplib only speaks HTTP proxies, so `socks5://` URLs are applied as host:port (domain-matching semantics stay faithful).

## Smoke test

```console
$ cmake -B build -S . -DCMAKE_BUILD_TYPE=Release -DHTTPLIB_USE_ZSTD_IF_AVAILABLE=OFF -DFETCHCONTENT_BASE_DIR=/home/user/deps-cache && cmake --build build -j
$ ./build/server --port 8000 --data-dir /tmp/conduit156 --proxy "http://proxy.example:8080"
$ ./build/server --port 8001 --data-dir /tmp/conduit156b --proxy '{"by_domain":[{"url":"http://proxy.example:8080","include":["*.example.com"],"exclude":["internal.example.com"]}]}'
$ ./build/tests
```
