# log-lens

![tests](https://img.shields.io/github/actions/workflow/status/sudeekshith-acharya/log-lens/tests.yml?branch=main&label=tests)

A small command line tool that reads a web server access log and tells you what is in it: how much traffic, who sent it, which pages people asked for, and which addresses are probing for things that do not exist.

I wrote it because reading a raw `access.log` by eye is useless past a hundred lines, and every tutorial on log analysis starts with a paid platform or a 200-line script. This is one file, no dependencies, and it answers the questions you actually ask first.

## What it prints

```
requests:      38
unique IPs:    5
error replies: 20
404 replies:   20

busiest addresses
  91.198.174.192       20
  203.0.113.24         8

most requested paths
  /assets/style.css                        6
  /projects                                4

paths that returned 404
  /wp-login.php                            1
  /.env                                    1

addresses that look like scanners
  91.198.174.192       20 requests, 20 errors (1.0), 20 missing paths
```

## Run it

```bash
python3 log_lens.py sample_access.log
```

Options:

```bash
python3 log_lens.py /var/log/nginx/access.log --top 10     # longer lists
python3 log_lens.py /var/log/nginx/access.log --json       # machine readable
cat access.log | python3 log_lens.py -                      # from stdin
```

Python 3.8 or newer. Nothing to install.

## What it reads

Common and Combined Log Format, the default for Apache and nginx:

```
203.0.113.24 - - [27/Dec/2026:21:00:11 +0530] "GET /projects HTTP/1.1" 200 1840 "-" "Mozilla/5.0"
```

Lines that are not requests are skipped, so a log with comments or truncated writes does not crash it.

## How the scanner rule works

An address is listed under "addresses that look like scanners" when it made at least 20 requests and either

- at least 60% of those requests came back as an error (4xx or 5xx), or
- it asked for 10 or more different paths that do not exist.

Both numbers are constants in `flag_scanners()`, so you can change them to suit your own traffic. The idea is to catch the shape of a scanner, which asks for a lot of things that are not there, rather than to block anything.

## Tests

```bash
python3 -m unittest -v
```

Eleven tests, standard library `unittest`. They cover parsing a good line, ignoring junk lines, the counting, the 404 list, the scanner rule including the case where a normal reader must not be flagged, and the command line with `--json`.

## What it does not do

- No geolocation, user agent analysis or charts.
- No live tailing. Point it at a file that already exists.
- Only the standard two log formats. Custom `log_format` lines in nginx will not parse.

## Files

| File | What it is |
| --- | --- |
| `log_lens.py` | the whole tool: parser, summary, scanner rule, command line |
| `test_log_lens.py` | the tests |
| `sample_access.log` | a small made-up log with normal traffic and one scanner, to try it on |

MIT licensed.
