# filharmony-web

> **Experimental.** Built for a private test network. Not audited. It can lose funds and sectors, and nothing about its interfaces is stable. Do not use it on mainnet.

The web front end of the filharmony miner assembly (see `../common/README.md`). It holds no miner state, so it can be restarted at any time.

The page shows:

- **Services**: every daemon in the `[assembly]` config, marked up, down (with the cause) or not configured;
- **Miner** and **Proving deadlines**: read from the chain through `[assembly.node]`;
- **Window PoSt** and **Block production**: the wdpost and winpost status, with pause/resume. A daemon that is offline shows why, and its buttons are disabled;
- **Sectors** and **Jobs** from every sealer, with a sealer column when there are several. "New sector" has a sealer picker, and each row has a next-step button (from the sealer's `sector_steps`);
- **NI sealer**: a nisealer listed as an `[[assembly.sealer]]` shows under Services (with its sector states) and under Sectors and Jobs, its rows marked NI, without next-step buttons: it seals by itself, and its sectors are committed by hand with `filharmony-nicommit`. A committed one is marked "on chain", and once its copy is removed from the nisealer it reads "handed over" instead of "removed". "New sector" on it runs `ni_sector_create`;
- **Sectors on chain**: every sector the miner actor has, whoever sealed it (`miner_sectors`): state, PoRep type, data, deadline and when it opens, expiration, pledge. A sector sealed elsewhere and copied in, like the NI sealer's once committed, shows here;
- **All tools**: a form for any tool, built from its schema.

**Confirmation.** A tool that spends FIL (kind `spends`) and a tool its daemon marks as destructive (it deletes files or stops a duty: pausing Window PoSt or block production, removing a sector, aborting a Snap Deal, cancelling a job) asks in a dialog that says what it does, whether it is started from its own button or from All tools.

**Timeouts.** Each panel is loaded on its own, so a daemon that does not answer leaves its panel with "no answer" while the others update. The server gives a forwarded call 15 s if the tool is of kind `read`, and 30 minutes otherwise (a tool that sends a message waits for it to land, 10 minutes by default; `job_wait`, which takes `timeout_seconds`, counts as one that waits). A call cut off there answers `504`; what it started is not undone, so look at the status before running it again.

## Requirements

- Linux, Go 1.27.3 or later.
- The `common` repo checked out next to this one: `go.mod` has `replace github.com/dire-states/filharmony-common => ../common`.
- The daemons to talk to (wdpost, winpost, sealers) and, for the chain views, a Lotus node; and the token file of each. Token files must be readable by their owner only.
- To serve anything but this machine, a token of its own:

```sh
openssl rand -hex 32 > ../run/tokens/web; chmod 600 ../run/tokens/web
```

## Run

```sh
make                                     # bin/filharmony-web
mkdir -p run && cp conf/web.example.toml run/web.toml
bin/filharmony-web -config run/web.toml  # http://127.0.0.1:8642
make test                                # go vet, go test -race; does not touch bin/
```

Relative paths in the config resolve against the config file's directory; the example's token paths (`../../run/tokens/…`) are the `run/tokens/` dir next to the repos, seen from `run/web.toml`. `deploy/filharmony-web.service` is a systemd user unit.

## Security

Whoever can use the API controls the miner, including spending FIL.

- **Token.** With `token_file` set, every `/api` request must carry `Authorization: Bearer <token>`. The page asks for the token once and keeps it in the tab's `sessionStorage`; it is never put in a URL, returned or logged. Without `token_file` the server only starts on a loopback `listen` address (the default, `127.0.0.1:8642`), and then every process on the machine, of any user, can drive the miner: set a token there too.
- **There is no TLS.** On another interface the token and every call cross the network in clear. Use it on a network you trust with the token, or put it behind a TLS proxy (and list the proxy's name in `hosts`).
- **Other sites.** `/api/call` requires the `X-Fil-Miner: 1` header and a JSON content type, so a page on another site can't drive the miner through a viewer's browser. Requests must also name the server by IP address, `localhost` or a name listed in `hosts`, and carry no foreign `Origin`, which stops a site that points a name of its own at the server (DNS rebinding).
- **The page.** Every value from a daemon is escaped before it goes into the page. The page is sent with a content security policy that allows its own script and style (by hash), requests to this server and nothing else, and may not be framed.
- **What it shows.** `/api/meta` and `system_status` give the daemons' internal URLs to everyone who can use the API: on loopback any local process, elsewhere the holders of the token.

## API

`GET /api/meta` (tools with their `kind` and `destructive` flag, sealers, network, the timeouts), `POST /api/call/{tool}` with the arguments as a JSON object (at most 1 MiB, else `413`) → `{"result"}` or `{"error"}` (plus `"unreachable": "<component>"` when a daemon is down, `"timeout": true` with `504` when it did not answer in time). `401` without the token when one is set.
