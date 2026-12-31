# Security Policy

## Reporting a vulnerability

Please report security issues in OIDCParity itself by email to imketan@gmail.com
instead of opening a public issue. Include the version, steps to reproduce, and
the impact you observed. This project is maintained on a best-effort basis, so response times are not guaranteed.

## Handling captures safely

HAR files frequently contain live bearer tokens, cookies, and personal data.

- OIDCParity never prints token values or query strings in its reports.
- Do not attach real captures to issues or pull requests. Redact them first or
  reproduce the problem with synthetic data.
- Only analyze traffic from systems you are authorized to test.
