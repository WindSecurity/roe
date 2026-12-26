# Roe Privacy Policy

Last updated: 26 December 2026

Roe is an open-source Chrome extension that finds hidden instructions aimed at AI agents in web pages and files, and stops agent actions that follow them. This policy covers the open-source edition of Roe, published by Wind Security.

## Summary

- Scanning happens on your device.
- Wind Security does not receive your browsing data, page content, files or findings. Roe has no account, analytics or telemetry.
- Roe makes two kinds of network request, both described below.

## What Roe reads

To do its job, Roe reads:

- The content of pages you open, including text, attributes, comments and images. This can include email and chat messages when they are open in a web page.
- Form fields, to count which kinds of sensitive data a page exposes to an agent.
- Clicks and form submissions, to tell agent-like input from your own and to stop risky agent actions.
- Files you choose to scan, and finished downloads if download scanning is on.

## What Roe stores on your device

Roe keeps these records in Chrome's extension storage:

- Your settings and the sites you have paused.
- Evidence: page address and title, time, and a short excerpt of each suspicious instruction.
- Agent access: page address and title, visit times, and the types and counts of sensitive data found. Samples are masked. Full card numbers, tokens and passwords are not saved in this record.
- Agent activity: page address, time, and the label of the button or form involved.
- Recent download scans: file name, time and findings.

An evidence excerpt is copied from the page, so it can contain whatever text was part of the suspicious instruction. Page addresses and titles can also contain personal information.

## Network requests

- **GitHub check.** On GitHub repository, issue and pull request pages, Roe requests the raw text from `api.github.com`, because hidden comments do not appear on the rendered page. The request contains the repository name and any issue or pull request number. Your GitHub cookies are not sent. GitHub receives your IP address, as with any request. You can turn this check off in the Roe popup.
- **Image check.** To scan an image on a page, Roe may request that image again from the address the page uses. Cookies and the referring page are not sent.

## Sharing

We do not sell your data, use it for advertising, or use it to assess creditworthiness or for lending. We do not transfer it to third parties, other than the requests described above, which are needed for Roe to work.

Roe's use of information complies with the Chrome Web Store User Data Policy, including the Limited Use requirements.

## Keeping and deleting data

Records stay on your device until you delete them or newer entries replace them. You can clear or export the logs from the Roe dashboard. Uninstalling Roe removes its stored data. Files you have exported stay where you saved them.

## Changes

If Roe's data handling changes, we will update this page and the date above.

## Contact

Open an issue at https://github.com/WindSecurity/roe/issues. Please do not include private information in a public issue.
