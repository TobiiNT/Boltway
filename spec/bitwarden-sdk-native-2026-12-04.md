# Does the Bitwarden Secrets Manager .NET SDK run where the broker would? Measured 2026-12-04

**Question.** `docs/decisions/credential-broker-2026-12.md` section 4.4 named an adapter over
`Bitwarden.Secrets.Sdk` as the broker's first secret source, and left one thing to measure before
building it: the package wraps a native library, so does that library load on the Linux the
broker's image would run?

**Answer, in three parts.**

1. **On linux-x64 with glibc: yes.** The native library loads and the client gets as far as an
   HTTPS request to the identity URL it was configured with.
2. **On the base image the other hosts here use, `mcr.microsoft.com/dotnet/aspnet:10.0-alpine`
   (musl): no.** `DllNotFoundException`; the library is linked against glibc. There is no musl
   build and no linux-arm64 build in the package.
3. **The package is not under an open-source licence**, and that was not one of the questions, but
   it decided what happened next. See *Licence* below.

---

## The package

| | |
|---|---|
| id, version | `Bitwarden.Secrets.Sdk` `1.0.0`, the only version on nuget.org on the date above (`v3-flatcontainer/bitwarden.secrets.sdk/index.json`) |
| nupkg sha256 | `12f75e250b74551df3cb039ecc01cb8d950408154da7c24231b728236a5764bc` |
| managed | `lib/net6.0/Bitwarden.Sdk.dll`; one dependency, `System.Text.Json` 8.0.5 |
| native assets | `runtimes/linux-x64`, `runtimes/osx-x64`, `runtimes/osx-arm64`, `runtimes/win-x64`. **Nothing for `linux-musl-*` or `linux-arm64`** |
| licence | `LICENSE.txt` in the package: *Bitwarden Software Development Kit License Agreement*, version 1, 17 March 2023 |
| source | nuspec `repository`: `bitwarden/sdk-sm`, commit `225e6cff4cb674241a7579f3fbd4b56075df4e86` |

`runtimes/linux-x64/native/libbitwarden_c.so`, read with `readelf -d` and `objdump -T`:

- `NEEDED`: `libgcc_s.so.1`, `libm.so.6`, `libc.so.6`, `ld-linux-x86-64.so.2`.
- Highest glibc symbol versions referenced: `GLIBC_2.29`, `GLIBC_2.33`, `GLIBC_2.34`.

So it needs glibc 2.34 or later, and the glibc loader by name.

## The probe

A console app, `net10.0`, referencing the package and nothing else. It creates the client with
both URLs under `example.invalid`, prints whether `libbitwarden_c` is mapped into the process
(read from `/proc/self/maps`), then logs in twice: once with a string that is not an access token
at all, and once with one that has an access token's shape (`0.<uuid>.<secret>:<base64 of 16 zero
bytes>`) and is valid for no account.

```csharp
using var client = new BitwardenClient(new BitwardenSettings
{
    ApiUrl = "https://api.example.invalid",
    IdentityUrl = "https://identity.example.invalid",
});
// print the /proc/self/maps lines naming bitwarden_c
foreach (var token in new[] { "not-an-access-token", "0." + Guid.Empty + ".notasecret:" + Convert.ToBase64String(new byte[16]) })
{
    try { client.Auth.LoginAccessToken(token, ""); }
    catch (Exception e) { Console.WriteLine("THREW " + e.GetType().FullName + ": " + e.Message); }
}
```

Published twice with the .NET SDK 10.0.404: portable (`dotnet publish -c Release`, which is how
the hosts' Dockerfiles publish), and for `-r linux-musl-x64 --self-contained false`. The second
copies the `linux-x64` library, because there is no musl one to pick.

## What it printed

**1. This session's container, Ubuntu 24.04.5, glibc 2.39, x86_64** (`dotnet run`):

```
rid=ubuntu.24.04-x64 os=Ubuntu 24.04.5 LTS arch=X64
client created
native loaded: .../bin/Debug/net10.0/runtimes/linux-x64/native/libbitwarden_c.so
THREW Bitwarden.Sdk.BitwardenAuthException: Access token is not in a valid format: Doesn't contain a decryption key
THREW Bitwarden.Sdk.BitwardenAuthException: error sending request for url (https://identity.example.invalid/connect/token)
```

**2. `mcr.microsoft.com/dotnet/aspnet:10.0`** (digest `sha256:446dbac5f411...`, amd64; Ubuntu
24.04.5, glibc 2.39), portable publish, `docker run --network none`:

```
rid=linux-x64 os=Ubuntu 24.04.5 LTS arch=X64
client created
native loaded: /app/runtimes/linux-x64/native/libbitwarden_c.so
THREW Bitwarden.Sdk.BitwardenAuthException: Access token is not in a valid format: Doesn't contain a decryption key
THREW Bitwarden.Sdk.BitwardenAuthException: error sending request for url (https://identity.example.invalid/connect/token)
```

The second exception is the native library failing to resolve a `.invalid` host, which is what
reaching the network looks like with no network. The request is made from inside the native
library: the probe holds no `HttpClient`, nothing in `Bitwarden.Sdk.dll` was seen making one
(not inspected beyond its public types), and the wording is the Rust `reqwest` client's rather than
`HttpRequestException`'s. Inferred from those three, not traced.

**3. `mcr.microsoft.com/dotnet/aspnet:10.0-alpine`** (digest `sha256:21c3f9798416...`, amd64; Alpine
3.24.4, musl), the base image both `hosts/*/Dockerfile` use, both publishes, `--network none`:

```
rid=linux-musl-x64 os=Alpine Linux v3.24 arch=X64
Unhandled exception. System.DllNotFoundException: Unable to load shared library 'bitwarden_c' or one of its dependencies.
```

`ldd` on the library inside that image says why:

```
Error loading shared library ld-linux-x86-64.so.2: No such file or directory (needed by .../libbitwarden_c.so)
Error relocating .../libbitwarden_c.so: __register_atfork: symbol not found
Error relocating .../libbitwarden_c.so: gnu_get_libc_version: symbol not found
Error relocating .../libbitwarden_c.so: __res_init: symbol not found
```

The client constructor throws, before any login: nothing of the SDK is usable on that image.

## Licence

Read from `LICENSE.txt` in the package on the date above. This is a reading of the text, not legal
advice, and it is the part of this file most worth a second reader.

- **3.1** grants use "solely" to develop, test and demonstrate a Compatible Application, for
  personal use by a family, or for an organisation's internal business operations "in connection
  with a paid license for a Bitwarden server product", and "in no case above may the Compatible
  Application be offered, licensed, or sold to a third party."
- **3.4**: "you may not copy modify, adapt, redistribute, decompile, reverse engineer, disassemble,
  or create derivative works of the SDK", outside contributions back to the vendor.

This repository is published under Apache-2.0 for strangers to build on, and its
`Directory.Packages.props` makes MIT or Apache-2.0 for every package a hard constraint, because a
deployment must be able to drop this code into its own product. A project here that references the
package does not itself redistribute it, but an image built from that project carries the native
library, and a deployment built on this repository is exactly a Compatible Application offered to a
third party. So the adapter was not built: whether a dependency under these terms may enter the
tree is the owner's decision, not one a change makes by adding a line to `Directory.Packages.props`.

## Not measured

- **The host's architecture.** The machine a deployment would run the broker on was not inspected.
  linux-x64 is assumed; on linux-arm64 the package has no library at all.
- **Alpine with a glibc shim.** `apk add gcompat` could not reach a package index from the
  container, so whether `gcompat` satisfies the `GLIBC_2.34` symbols was not tried. The broker host
  has no Dockerfile yet, so a glibc base image is the simpler route if the adapter is built.
- **A real login, or reading a secret.** No access token was used; the probe proves the library
  loads and reaches the network, not that it reads a value.
- **Whether the native HTTP client honours `HTTPS_PROXY`**, follows redirects, or bounds a response.
  It is outside `GuardedTransport` either way, which S-78 would have to say for this adapter.
- **The `bws` command-line tool**, the same vendor's other client, and its licence.
