# Log File Analyzer

![tests](https://github.com/asad6345/log-file-analyzer/actions/workflows/tests.yml/badge.svg)

See which pages Googlebot or Bingbot really crawls, using your server access logs. No dependencies.

## What it does

- Bot hits by status code, day and site section
- Share of crawling spent on URLs with parameters
- Most crawled error URLs (4xx and 5xx)
- CSV with hits, status codes and last crawl date for every URL
- `--verify` confirms bot IPs with reverse and forward DNS, since anyone can fake a user agent

## Install

Requires Python 3.9 or later. Automatic tests run on 3.13 and 3.14.

```bash
git clone https://github.com/asad6345/log-file-analyzer.git
cd log-file-analyzer
```

## Usage

```bash
python log_analyzer.py examples/access.log
python log_analyzer.py access.log access.log.1.gz --verify
python log_analyzer.py access.log --bot bingbot --top 20
```

## Good to know

- Reads the Apache/Nginx **combined** log format, plain or `.gz`. Lines it cannot read are counted and skipped.
- Without `--verify`, fake bots are included in the numbers.
- If the site is behind a CDN, use logs that contain the real visitor IP.

## Tests

```bash
pip install pytest
pytest
```

## Related tools

- [Schema Validator](https://github.com/asad6345/schema-validator)
- [Internal Link Graph](https://github.com/asad6345/internal-link-graph)
- [Hreflang Checker](https://github.com/asad6345/hreflang-checker)
- [Redirect Mapper](https://github.com/asad6345/redirect-mapper)
- [GSC Insights](https://github.com/asad6345/gsc-insights)
- [Technical SEO Audit Tool](https://github.com/asad6345/technical-seo-audit-tool)

## Author

Designed by **Asad Sharif**, technical SEO specialist.
