# libtls

TLS 1.2 and 1.3 for Echo, over [libtcp](https://github.com/echolang/libtcp).

- `tls::Server` puts a certificate between accepting a connection and serving it
- `tls::Client` connects to a server whose certificate you know
- `tls::Stream` is a `tcp::Link`: code written for one runs encrypted without knowing

The cryptography is [Mbed TLS](https://github.com/Mbed-TLS/mbedtls), vendored and compiled with the module. There is no OpenSSL to install.

## Installation

From your project directory:

```bash
epm add echolang/libtls
```

darwin, linux, and windows, like libtcp.

## HTTPS with libhttp

```echo
$tls = guard tls::Server::load(certificate: 'fullchain.pem', key: 'privkey.pem');
http::Server $app = http::Server();

$app->secure($tls);
$app->get('/', (http::Request $req) => http::Response(text: 'hello'));

guard $app->listen('0.0.0.0', 443);
```

## A server

`load` reads two PEM files: the certificate with its intermediates behind it, and its private key, RSA or EC, not encrypted. That is what certbot writes as `fullchain.pem` and `privkey.pem`. It fails when a file is missing, does not parse, or when the key is not the certificate's, so a wrong pair stops at the start and not at the first visitor. `of` takes the PEM text itself.

```echo
tcp::Stream $accepted = guard $maybe;
tls::Stream $s = guard $tls->accept($accepted) else ($e) {
    return;
}

string $got = '';
guard $s->read($got, 4096, tcp::Deadline(ms: 5000));
guard $s->write('hello', tcp::Deadline(ms: 5000));
$s->close();
```

One `tls::Server` serves any number of threads.

### When it does not load

`load`, `of`, `reload` and `Client::trusting` answer a `tls::LoadError`. Print it, or match on what you can do something about:

```echo
$tls = guard tls::Server::load(certificate: 'fullchain.pem', key: 'privkey.pem') else ($e) {
    die("no https: {$e}");
}
```

| Case | What is wrong |
|---|---|
| `unreadable($path, $why)` | the file cannot be read |
| `certificate($why)` | the certificate, or a client's roots, does not parse |
| `key($why)` | the private key does not parse, or is encrypted |
| `mismatch` | the key belongs to another certificate |
| `protocols($why)` | too many ALPN names, or one that is empty, too long or has a comma or a NUL in it |
| `notFromFiles` | `reload()` on a server made with `of`: hand it the new PEM text |
| `setup($why)` | no memory, or no randomness to start with |

Everything on a connection fails with `tcp::Error`, as on a plain stream.

### Renewals

```echo
$renewed = $tls->reload();

if (!$renewed->has_value()) {
    echo "kept the old certificate: {$renewed->failure()}";
}
```

`reload` reads the files again. New connections get the new certificate, open ones keep theirs, and nothing restarts. When it fails, nothing changes.

A server made with `of` has no files to read: hand `reload(certificate: $pem, key: $keyPem)` the new text. It works on any server.

### Protocols

`protocols` are the ALPN names a server offers, the preferred one first, and `http/1.1` when you say nothing. A client that asks only for others is refused; one that does not ask is served. `$s->protocol()` is what both agreed on, and `$s->version()` is `12` or `13`.

## A client

```echo
$roots = guard std::fs::readfile('our-ca.pem');
$client = guard tls::Client::trusting(roots: $roots);

tcp::Stream $plain = guard tcp::Stream::connect(host: 'db.internal', 5433, tcp::Deadline(ms: 2000));
tls::Stream $s = guard $client->connect($plain, host: 'db.internal');
```

A client trusts the roots you give it and nothing else. The certificate has to carry the name in `host`, and there is no switch that turns that off. It does not read the system's list of public CAs, so it is for servers you run, not for the open web.

`host` may be an IP address when the certificate names it. It is sent as the server name (SNI) too, which the standard does not allow for addresses, so a strict server may refuse it. Use a name where you can.

## The connection

`tls::Stream` has the methods of a `tcp::Stream`, with the same deadlines and the same errors. What is different:

- **The handshake** runs with the first read or write. Call `tryHandshake` yourself to give it a deadline of its own: true is done, false means wait for what `needs(null)` says and call again.
- **A write that times out during the handshake** ends the connection: reads answer `.broken` too, because the handshake cannot finish any more.
- **A failure of the TLS layer** is `tcp::Error::layer`, with the reason. The connection is no use after it.
- **One reader at a time.** Another thread may write or close meanwhile, but two that read at once can leave one waiting for bytes the other took off the socket already.
- **How it ended matters.** `.eof` means the peer said goodbye, so you have everything. A connection cut without one is `.layer`, because someone in the middle can cut one too. Reads end there; writes still work.
- **On a poller**, read until null before you wait, or ask `buffered()`. Bytes that came off the socket already are not reported by any poller. Arm it for `needs(...)`, not for what you want: a read can wait on a write here.
- **`tryWrite` takes bytes before they are out.** They are on their way once `tryFlush` answers true.
- **`trySendFile`** reads and encrypts the file, since the kernel cannot.

An open connection costs memory: a libhttp server on macOS holds 87 KB for each idle one, against 16 KB for a plain one. Most of it is Mbed TLS's record buffers.

## What it speaks

TLS 1.2 and 1.3. ECDHE key exchange only, so a key that leaks later does not open old recordings. AES-GCM and ChaCha20-Poly1305. X25519, P-256, P-384, P-521. RSA and ECDSA certificates.

Not here: TLS 1.0 and 1.1, client certificates, several certificates picked by name (SNI), session resumption, the system's trust store, TLS 1.3 key updates: a peer that sends one ends the connection with `.layer`.

## Updating Mbed TLS

```bash
scripts/vendor.sh 4.1.2 <sha256 from the release>
```

It replaces `c/mbedtls` with the release's own files, never edited. What is switched on is in `c/config`. The branch in use, 4.1, is supported until March 2029.

## Testing

```bash
echoc test
echoc prove
```

`echoc prove` checks the laws in `laws/`: what a connection waits for, in every state it can be in. A handshake always waits for the peer, ciphertext that is owed always waits for room, and a side that is shut is never waited for. The sessions, the sockets and Mbed TLS are the tests' job.

`tests/certs` holds a CA and three certificates for `localhost` that protect nothing. `scripts/certs.sh` makes them again.
