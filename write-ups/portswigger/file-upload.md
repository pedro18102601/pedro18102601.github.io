---
layout: default
title: "PortSwigger — File Upload Vulnerabilities"
permalink: /write-ups/portswigger/file-upload/
---

# PortSwigger — File Upload Vulnerabilities

## Overview

This page documents my notes and write-ups from the **File Upload Vulnerabilities** module of PortSwigger Web Security Academy.

File upload vulnerabilities arise when a web server allows users to upload files without sufficiently validating their name, type, contents, or size. In the worst case, a server accepts a server-side script (such as a PHP file) and is configured to execute it, which lets an attacker deploy a web shell and achieve remote code execution (RCE). From there the attacker can read and write arbitrary files, exfiltrate sensitive data, and pivot to internal infrastructure. Weaker outcomes include overwriting critical files through unsanitised filenames and denial of service by exhausting disk space.

A useful way to frame the whole module is as a chain of two independent conditions that both have to hold for RCE:

- **The malicious file reaches disk** with an executable extension, which means defeating whatever upload validation is in place (Content-Type checks, extension blacklists, content/signature checks).
- **The server executes it** when requested, which depends on the directory configuration and on the extension the server sees at serve time.

Most of the labs attack one or both of these conditions, and the recurring technique is exploiting a **disagreement between layers**: the component that validates the file and the component that stores or serves it interpret the same bytes differently. A filter that reads a filename one way, a filesystem that writes it another way, an XML parser that decodes what a WAF never saw, an interpreter that runs bytes an image validator approved. Every bypass in this module is a variation on that theme.

A second recurring idea is that **client-controlled signals are not a defense**: the `Content-Type` header of a multipart part, the file extension, and even the presence of image structure are all things an attacker can forge or satisfy while still smuggling executable code.

---

## Labs Covered and Main Technique

| # | Lab | Difficulty | Main Technique |
| --- | --- | --- | --- |
| 01 | Remote code execution via web shell upload | Apprentice | Unrestricted upload of a PHP web shell |
| 02 | Web shell upload via Content-Type restriction bypass | Apprentice | Forging the part `Content-Type` header |
| 03 | Web shell upload via path traversal | Practitioner | `../` in filename, URL-encoded (`..%2f`) |
| 04 | Web shell upload via extension blacklist bypass | Practitioner | `.htaccess` mapping a custom extension to PHP |
| 05 | Web shell upload via obfuscated file extension | Practitioner | Null byte (`exploit.php%00.png`) |
| 06 | Remote code execution via polyglot web shell upload | Practitioner | PHP embedded in JPEG metadata via ExifTool |
| 07 | Web shell upload via race condition | Expert | Access during the write/validate/delete window |

The standard web shell used throughout is a parameterised one-liner:

```php
<?php echo system($_GET['command']); ?>
```

It passes an arbitrary OS command through the `command` query parameter to the server's shell and echoes the output into the HTTP response body. The primitive is identical to OS command injection. The difference is that instead of injecting into a parameter the legitimate code already passes to a shell, the attacker uploads the code that makes the call. Every lab targets the same goal: read `/home/carlos/secret` and submit it.

---

# Lab 01 — Remote code execution via web shell upload

## Objective

A blog application has an avatar upload function with no validation. Upload a web shell, use it to read `/home/carlos/secret`, and submit the value.

## Methodology

After logging in with the provided credentials (`wiener:peter`), the avatar upload on `/my-account` was the obvious entry point, and the lab title confirmed the upload is unrestricted. I created a local `exploit.php` containing the parameterised web shell and uploaded it as an avatar.

The upload itself is only half the attack: the shell is useless until it can be invoked. I went to the Proxy HTTP history and found the GET that serves the avatar back:

```
GET /files/avatars/exploit.php
```

In Repeater I appended the command as a query parameter:

```
GET /files/avatars/exploit.php?command=cat+/home/carlos/secret
```

The response body contained the secret, which solved the lab.

## Finding

The server stores the uploaded file under a predictable path (`/files/avatars/`) and is configured to execute PHP there. Because `$_GET['command']` is populated from the request before the script runs, the shell executes whatever command is supplied and returns its output.

## Impact

This is the worst-case file upload outcome: accepting a server-side script and executing it yields immediate RCE. The attacker gains arbitrary command execution as the web server user, which means reading and writing arbitrary files, data exfiltration, and lateral movement. The decisive reconnaissance step is locating the path where uploads are served, without it the shell sits on disk but can never be triggered.

## Lesson Learned

Uploaded files must never be stored in a location where the server will execute them, and server-side scripts should never be accepted by an upload function at all. Allow-list the permitted file types and store uploads outside the web root (or on a separate domain) so they are served as static content only.

---

# Lab 02 — Web shell upload via Content-Type restriction bypass

## Objective

The avatar upload validates the file's `Content-Type`. Upload a web shell, read `/home/carlos/secret`, and submit it.

## Methodology

I first uploaded a genuine image and intercepted the request to study the structure of a valid `multipart/form-data` upload (`POST /my-account/avatar`). I then uploaded `exploit.php` unchanged. The server responded `403` with a message stating that the type `application/x-php` is not allowed and that only `image/jpeg` and `image/png` are accepted, which pinpoints the check: it reads the `Content-Type` header of the file part.

Because that header is set by the client, it is trivially forgeable. I intercepted the upload and changed the file part's header from:

```
Content-Type: application/x-php
```

to:

```
Content-Type: image/jpeg
```

The upload was accepted. I then invoked the shell through its served path and the command output returned the secret, solving the lab.

## Finding

The validation trusts a value that is entirely under the attacker's control. The `Content-Type` of a multipart part is declarative, not derived from the file contents, so claiming `image/jpeg` for a PHP payload defeats the check without changing a single byte of the file.

## Impact

Any defense based on a client-supplied signal is not a defense. The file contents (an executable PHP script) never changed, only the attacker's description of them did. As a side observation, the upload error page reflected the submitted header unsanitised, making it vulnerable to reflected XSS, a reminder that error paths are part of the attack surface.

## Lesson Learned

Never trust the client-supplied `Content-Type`. Determine the file type server-side from its actual contents, and combine that with an extension allow-list and execution-disabled storage. Validating an attacker-controlled header is security theatre.

---

# Lab 03 — Web shell upload via path traversal

## Objective

The upload stores files in a directory where execution is disabled. Upload a web shell, get it to execute anyway, and read `/home/carlos/secret`.

## Methodology

I uploaded the web shell and accessed it. Instead of executing, the server returned the raw PHP source (visible in the body, with an image/text `Content-Type`), which told me immediately that `/files/avatars/` has PHP execution turned off.

Looking at the upload request, the `filename` field of the multipart part is the value the server concatenates onto the upload directory to build the storage path. If it is not sanitised, poisoning it moves the file. I tried to climb one level into a directory that does execute PHP:

```
filename="../exploit.php"
```

The response reported the file as `avatars/exploit.php`: the `../` had been stripped. A sanitiser was removing the literal traversal sequence. I defeated it by URL-encoding the slash:

```
filename="..%2fexploit.php"
```

This time the response echoed `avatars/../exploit.php`, confirming the traversal survived. I then invoked the shell one level up:

```
GET /files/exploit.php?command=cat+/home/carlos/secret
```

The secret returned, solving the lab.

## Finding

Two layers disagree about the filename. The filter searches for the literal string `../` and does not recognise `..%2f`, so it lets it through. A lower layer then URL-decodes `%2f` back to `/`, reconstructing the traversal when the path is actually used. The echoed `avatars/../exploit.php` is the proof of both layers acting in different orders.

## Impact

Disabling execution in the upload directory is a reasonable hardening measure, but it is defeated the moment the filename controls the storage path. The traversal escapes the sandboxed directory into a sibling that executes, turning a "safe" upload location into RCE. If the traversal reached further up the tree, it could also overwrite arbitrary files.

## Lesson Learned

The filename supplied by the client must never be used to build a storage path. Strip directory information entirely and generate a new, server-controlled name. Filtering for a literal `../` is insufficient because encoded and double-encoded forms (`%2f`, `%252f`) bypass a naive string match, validation must happen after full decoding and canonicalisation.

---

# Lab 04 — Web shell upload via extension blacklist bypass

## Objective

The upload blacklists dangerous extensions such as `.php`. Upload a web shell, achieve execution, and read `/home/carlos/secret`.

## Methodology

I confirmed the blacklist by uploading `exploit.php`, which was rejected. Rather than hunt for an obscure still-executable extension (`.phtml`, `.php5`), I went straight for the `.htaccess` vector that the module describes, because it is the more reliable primitive.

I uploaded a file named `.htaccess` containing a single directive:

```
AddType application/x-httpd-php .evil
```

This tells Apache to treat `.evil` files as PHP. The `.htaccess` is not on the extension blacklist, so it was accepted and landed in the uploads directory. I then uploaded the web shell as `exploit.evil`, which is not blacklisted either, and invoked it:

```
GET /files/avatars/exploit.evil?command=cat+/home/carlos/secret
```

The secret returned, solving the lab.

## Finding

A blacklist is a list of what is forbidden, so it is only as good as its completeness, and completeness is practically impossible. The `.htaccess` bypass is more powerful than simply guessing an alternative extension: `.evil` is not executable by nature, the uploaded `.htaccess` teaches the server to execute it. Guessing `.phtml` depends on the server already being configured for that extension, `.htaccess` carries its own configuration along with the attack.

## Impact

The attacker does not search for a gap in the existing configuration, they bring the configuration. The only precondition is that the server honours per-directory `.htaccess` files and allows one to be uploaded (normally these config files are not user-writable). The IIS equivalent is `web.config`. The directive applies only to the directory where the `.htaccess` lands, which is why both files have to arrive in the same folder.

## Lesson Learned

Allow-list permitted extensions rather than blacklisting dangerous ones, and treat configuration filenames (`.htaccess`, `web.config`) as never-uploadable. A blacklist is fundamentally weaker than an allow-list because the attacker only needs one extension the author forgot, while an allow-list only needs the short set of types the application genuinely requires.

---

# Lab 05 — Web shell upload via obfuscated file extension

## Objective

The upload validates the extension (only `jpg` and `png` are accepted), but validates and stores the name differently. Upload a web shell, execute it, and read `/home/carlos/secret`.

## Methodology

Uploading `exploit.php` returned an error stating only JPEG and PNG are accepted, confirming an extension check. I hit two obstacles in sequence.

First I tried a double extension, `exploit.php.png`. It passed the filter, but accessing it returned the raw source with `Content-Type: image/png`: Apache read the **last** extension (`.png`) and served it as a static image without executing. Filter and server agreed it was a PNG, so the upload succeeded but never ran.

The fix was a null byte between the two extensions:

```
filename="exploit.php%00.png"
```

The validation reads the whole string, sees the trailing `.png`, and allows it. When the file is written to disk, the C-level filesystem layer truncates the string at the null byte, so the file is saved as `exploit.php`. The upload confirmation reported the saved name as `exploit.php`, which was the decisive signal. Apache then saw `.php`, executed it, and the invocation returned the secret:

```
GET /files/avatars/exploit.php?command=cat+/home/carlos/secret
```

## Finding

A double extension alone is not enough when the server serves by the last extension. The attack needs a trick that makes the filter see `.png` while the disk saves `.php`. The null byte (`%00`) does exactly that by truncating the string at write time. This is the same layer-disagreement principle as path traversal, applied to the name's extension rather than its directory. The name the server reports saving is the reliable indicator of whether the trick worked.

## Impact

The disagreement is between the validator (which reads the full string) and the filesystem (which stops at the null terminator). It exploits the way C-based string handling treats `\0` as end-of-string. Once the file persists as `exploit.php`, execution follows automatically from the server's PHP mapping.

## Lesson Learned

Validate after full canonicalisation of the filename, and reject names containing null bytes or multiple extensions outright. Better still, discard the client filename entirely and assign a server-generated name with a single allow-listed extension, which removes every obfuscation vector at once.

---

# Lab 06 — Remote code execution via polyglot web shell upload

## Objective

 The upload validates the file contents (it checks that the file is genuinely an image). Upload a web shell that is also a valid image, execute it, and read `/home/carlos/secret`.

## Methodology

Both an obfuscated extension and a plain `.php` were rejected with a "not an image" error, confirming content-based validation (image dimensions and the JPEG signature bytes `FF D8 FF`) rather than an extension or Content-Type check.

I built a polyglot with ExifTool, embedding the PHP payload in the `Comment` metadata field of a real JPEG:

```
exiftool -Comment='<?php echo system($_GET["command"]); ?>' input.jpeg -o polyglot.php
```

The resulting file is a structurally valid JPEG (correct dimensions and magic bytes) that also carries executable PHP. The upload passed content validation, and invoking it executed the payload:

```
GET /files/avatars/polyglot.php?command=cat+/home/carlos/secret
```

The secret returned among a large amount of binary noise, solving the lab.

## Finding

A polyglot is a single file read two ways: a valid image to the content validator, an executable script to the PHP interpreter. Content validation only proves "a valid image exists in here", not "this is only an image". The disagreement is now on the axis of what the file *is* versus what it *does*.

## Impact

The response was roughly 49 KB of garbage with the command output mixed in, because the interpreter executes only what sits between `<?php ?>` and emits every other byte (the raw image data) as literal text outside the tags. The secret appeared near the start because the `Comment` field sits near the beginning of the JPEG. This is the trade-off of the polyglot: it defeats the strongest of the common validations, but pays for it with noisy exfiltration compared to a clean `.php` shell. In a hardened target with layered defenses, the polyglot would be combined with extension obfuscation and a forged Content-Type to pass all checks at once.

## Lesson Learned

Content validation is more robust than header or extension checks, but it is not sufficient on its own, because an image can carry a payload in its metadata. Combine it with the earlier defenses: assign a server-generated filename with an allow-listed extension, store uploads where they cannot be executed, and re-encode uploaded images server-side (which destroys embedded payloads).

---

# Lab 07 — Web shell upload via race condition

## Objective

The upload performs robust validation, but it is possible to bypass it entirely by exploiting a race condition in how the file is processed. Upload a web shell, execute it, and read `/home/carlos/secret`.

## Methodology

Reconnaissance ruled out the earlier vectors: a plain `.php` was rejected, the null byte did not truncate (modern PHP patched that behaviour), and a polyglot uploaded as an image persisted but was served as `image/jpeg` and never executed. The persistence itself was the clue: a file that survives validation is served as a static image and cannot execute, so it is a dead end.

That reframed the problem. If a `.php` is written to disk *before* the validation runs and deleted *after* it fails, there is a window in which the file exists and is executable. The error message "only JPEG and PNG allowed" is the end of that story (validation ran and deleted the file), not proof that the file never touched disk.

I confirmed and exploited the window by racing two requests in Burp Repeater:

- **Request A:** `POST /my-account/avatar` uploading a plain `exploit.php` (the one-line shell, no image).
- **Request B:** `GET /files/avatars/exploit.php?command=cat+/home/carlos/secret`.

I put both in a tab group and used **Send group in parallel**. The first two attempts missed, but on the third the GET landed inside the window and returned a clean `200 text/html` with the secret, solving the lab.

## Finding

The data-isolation layer is gone: the only variable is timing. The robust validation is not tricked, it is skipped in time, because the file is accessible for a few milliseconds between write and deletion. The winning payload is a plain `.php` (not a polyglot), which is why the output came back clean rather than buried in image bytes.

## Impact

The polyglot and the plain shell are opposites here: the file that survives validation (the image) is the one that never executes, and the file that executes (the `.php`) is the one that does not survive. The race exists precisely to catch the second file during the instant it exists. For a short window, robust validation provides no protection at all. Where the window is too narrow for a manual parallel send, Turbo Intruder (a free Burp extension that scripts one upload followed by a burst of many GETs) is the canonical tool. Hammering many GETs per upload raises the probability that one lands inside the window.

## Lesson Learned

Never place an uploaded file in a publicly accessible location, even temporarily. Validate the file in a sandbox or temporary directory that is not served, and only move it to its final location after it passes. A validate-then-delete-in-place design leaves an exploitable window no matter how strong the validation is.

---

# General Takeaways

## Common Patterns Across Labs

Two ideas run through the entire module.

The first is **disagreement between layers**. Almost every bypass works because the component that validates a file and the component that stores or serves it interpret the same input differently: a filter that reads `../` literally versus a decoder that turns `..%2f` back into a traversal, a validator that reads a full filename versus a filesystem that truncates at a null byte, a WAF-free content check versus an interpreter that runs bytes an image validator approved, a validator that runs after the file is already on disk. Finding the bypass means finding the two layers and the assumption they do not share.

The second is that **client-controlled signals are not a defense**. The `Content-Type` header, the file extension, and even the presence of valid image structure are all things an attacker can forge or satisfy while still carrying executable code. Each lab retires one of these as a standalone control.

A third, structural observation: RCE needs two independent conditions, the file reaching disk with an executable extension, and the server executing it on request. Labs 03 and 07 show that satisfying the first without the second (execution disabled, or the file deleted) is not enough, and the attack is really about making both true at the same instant.

## Testing Methodology

My general workflow for file upload testing:

1. Find the upload function and intercept a *legitimate* upload first, to learn the request structure (the multipart fields, the storage path, the served URL).
2. Upload a plain web shell unchanged and read the response: does it reject on extension, on Content-Type, or on content, and does the error message leak which?
3. Locate where uploads are served. Remember that Burp's Intercept auto-forwards image requests by default, so the serving GET appears in Proxy HTTP history, and the served path is also written in the page's `<img src>` attribute.
4. Access the uploaded shell and check whether it executes or returns source (the `Content-Type` of the response tells you): source means execution is disabled in that directory.
5. Choose the bypass to match the validation: forge `Content-Type` for a header check, `.htaccess` or allow-listed-looking extensions for a blacklist, null byte or double extension for name-parsing gaps, a polyglot for content validation, path traversal to escape a non-executing directory.
6. Watch the name the server reports saving, it is the reliable signal that a name-obfuscation trick worked.
7. If validation is robust and the file is deleted, test for a race condition: upload and access in parallel, repeatedly.
8. Invoke the shell and exfiltrate, prefer a plain `.php` for clean output when the validation allows it, and a polyglot only when content validation forces it.

## Remediation Notes

- Allow-list permitted file extensions: never blacklist dangerous ones.
- Determine the file type server-side from its contents, never from the client-supplied `Content-Type`.
- Discard the client filename entirely and assign a server-generated name, strip directory information and reject null bytes and multiple extensions.
- Store uploads outside the web root or on a separate domain, served as static content only, so they can never be executed.
- Re-encode uploaded images server-side to destroy any embedded payload.
- Validate in a non-served sandbox and move the file to its final location only after it passes, to close the race-condition window.
- Treat configuration files (`.htaccess`, `web.config`) as never-uploadable.
- Do not rely on a single control, the module shows each one (Content-Type, extension, content) falling on its own.

---

# Final Reflection

This module was a progression in defeating increasingly robust validation, and the thread connecting every lab is that a bypass lives in the gap between two components that read the same bytes differently. The early labs retire the naive controls (no validation, a trusted header), the middle labs exploit name-parsing and configuration gaps, and the final labs show that even content validation and a genuinely robust check fall, one to a polyglot, the other to timing.

The most transferable insight is to stop asking "what file passes the validation" and start asking "where do the validator and the storage/serving layer disagree". That reframing is what turned the race condition from a guessing game into a clear plan: the validation was never going to be tricked by a clever file, it was going to be skipped in the instant between write and delete. The winning payload there was the simplest possible shell, not the most elaborate one, a reminder that the right answer is the one that matches the actual mechanism, not the most sophisticated tool available.

The other lasting lesson is diagnostic discipline: reading the `Content-Type` of a response to tell execution from static serving, reading the saved filename to confirm a truncation, and reading an error message as the *end* of a process rather than proof that nothing happened. As with the SQL injection module, the details of transmission and interpretation, an encoded slash, a null byte, a browser cache hiding a request, caused more dead ends than the core technique, and learning to read the cause of a failure rather than its mere presence was as valuable as learning the attacks themselves.
