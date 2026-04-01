# Prowler Cloud - IaC Security GitHub Action

<p align="center">
  <img src="images/prowler-logo.svg" alt="Prowler" width="120" />
</p>

<p align="center">
  <strong>Shift-left security scanning for Infrastructure as Code</strong><br/>
  Detect misconfigurations, secrets, vulnerabilities, and license issues in Terraform, CloudFormation, Kubernetes, Dockerfiles, Helm charts, and more — directly in your CI/CD pipeline.
</p>

<p align="center">
  <a href="https://github.com/prowler-cloud/prowler-iac-action/actions"><img src="https://img.shields.io/github/actions/workflow/status/prowler-cloud/prowler-iac-action/ci.yml?label=CI&logo=github" alt="CI"></a>
  <a href="https://github.com/marketplace/actions/prowler-cloud-iac-security"><img src="https://img.shields.io/badge/GitHub%20Marketplace-Prowler%20IaC-blue?logo=github" alt="Marketplace"></a>
  <a href="https://docs.prowler.com"><img src="https://img.shields.io/badge/docs-prowler.com-blueviolet" alt="Docs"></a>
  <a href="https://github.com/prowler-cloud/prowler"><img src="https://img.shields.io/github/stars/prowler-cloud/prowler?style=social" alt="Stars"></a>
</p>

---

## How It Works

This action installs [Prowler](https://github.com/prowler-cloud/prowler) and [Trivy](https://github.com/aquasecurity/trivy) (used as the underlying scanning engine), then runs `prowler iac` against your IaC files. Results can be:

- Displayed as **inline PR annotations** (errors and warnings on the code that triggered findings)
- Exported in **JSON-OCSF, HTML, or CSV** formats
- Pushed to **[Prowler Cloud](https://prowler.com)** for centralized visibility and compliance tracking
- Uploaded as **SARIF** to GitHub Code Scanning

<p align="center">
  <img src="images/annotations-example.png" alt="PR annotations showing Prowler findings inline on changed files" width="800" />
</p>

## Supported IaC Frameworks

| Framework | File Types |
|-----------|-----------|
| Terraform | `.tf`, `.tf.json`, `.tfvars` |
| Terraform Plan | JSON plan output |
| CloudFormation | YAML/JSON templates |
| Kubernetes | YAML manifests |
| Helm | Chart directories |
| Dockerfile | `Dockerfile` |
| Azure ARM | JSON templates |
| Ansible | YAML playbooks |

---

## Quick Start

### Minimal — Scan on every PR

```yaml
name: Prowler IaC Scan
on:
  pull_request:
    paths:
      - '**.tf'
      - '**.yml'
      - '**.yaml'
      - 'Dockerfile'

permissions:
  contents: read
  security-events: write  # Required for SARIF upload

jobs:
  prowler-iac:
    runs-on: ubuntu-latest
    steps:
      - uses: actions/checkout@v4

      - name: Run Prowler IaC Scan
        uses: prowler-cloud/prowler-iac-action@v1
        with:
          scan_path: "."
          severity: "critical high"
          fail_on_severity: "critical"
```

### Full — With Prowler Cloud + SARIF Upload

```yaml
name: Prowler IaC Scan
on:
  pull_request:
    paths:
      - 'terraform/**'
      - 'k8s/**'
  push:
    branches: [main]

permissions:
  contents: read
  security-events: write
  pull-requests: write

jobs:
  prowler-iac:
    runs-on: ubuntu-latest
    steps:
      - uses: actions/checkout@v4

      - name: Run Prowler IaC Scan
        id: prowler
        uses: prowler-cloud/prowler-iac-action@v1
        with:
          api_key: ${{ secrets.PROWLER_CLOUD_API_KEY }}
          scan_path: "./terraform"
          severity: "critical high medium"
          scanners: "misconfig secret vuln"
          output_formats: "json-ocsf html csv"
          output_directory: "prowler-results"
          push_to_cloud: "true"
          show_annotations: "true"
          fail_on_severity: "high"

      - name: Upload HTML Report
        if: always()
        uses: actions/upload-artifact@v4
        with:
          name: prowler-iac-report
          path: prowler-results/

      - name: Post Summary to PR
        if: always() && github.event_name == 'pull_request'
        uses: actions/github-script@v7
        with:
          script: |
            const critical = '${{ steps.prowler.outputs.critical_count }}';
            const high = '${{ steps.prowler.outputs.high_count }}';
            const medium = '${{ steps.prowler.outputs.medium_count }}';
            const low = '${{ steps.prowler.outputs.low_count }}';
            const total = '${{ steps.prowler.outputs.total_findings }}';

            const body = `## 🛡️ Prowler IaC Scan Results

            | Severity | Count |
            |----------|-------|
            | Critical | ${critical} |
            | High | ${high} |
            | Medium | ${medium} |
            | Low | ${low} |
            | **Total** | **${total}** |

            [View full report in Prowler Cloud](https://app.prowler.com)`;

            github.rest.issues.createComment({
              issue_number: context.issue.number,
              owner: context.repo.owner,
              repo: context.repo.repo,
              body
            });
```

### SARIF Upload to GitHub Code Scanning

To see Prowler findings in the GitHub **Security** tab alongside CodeQL results:

```yaml
      - name: Run Prowler IaC Scan
        id: prowler
        uses: prowler-cloud/prowler-iac-action@v1
        with:
          scan_path: "."
          output_formats: "json-ocsf csv sarif"
          output_directory: "prowler-results"

      - name: Upload SARIF to GitHub Security
        if: always()
        uses: github/codeql-action/upload-sarif@v3
        with:
          sarif_file: prowler-results/
          category: prowler-iac
```

---

## Inputs

| Input | Description | Required | Default |
|-------|-------------|----------|---------|
| `api_key` | Prowler Cloud API key (`pk_...`) for pushing results | No | — |
| `scan_path` | Path to the directory containing IaC files | No | `.` |
| `scan_repository_url` | Remote Git repo URL to scan (mutually exclusive with `scan_path`) | No | — |
| `severity` | Filter by severity (space-separated: `critical high medium low`) | No | — |
| `scanners` | Trivy scanners to enable (space-separated: `misconfig secret vuln license`) | No | `misconfig secret` |
| `output_formats` | Output formats (space-separated: `json-ocsf html csv sarif`) | No | `json-ocsf` |
| `output_directory` | Directory to write scan results | No | `prowler-output` |
| `push_to_cloud` | Push results to Prowler Cloud | No | `false` |
| `provider_uid` | Provider identifier in Prowler Cloud | No | Repository URL |
| `exclude_path` | Paths to exclude (comma-separated) | No | — |
| `python_version` | Python version to use | No | `3.12` |
| `prowler_version` | Pin a specific Prowler version | No | Latest |
| `trivy_version` | Pin a specific Trivy version | No | Latest |
| `show_annotations` | Show inline PR annotations for findings | No | `true` |
| `fail_on_severity` | Fail workflow at this severity or above (`critical`, `high`, `medium`, `low`) | No | — |
| `extra_args` | Additional arguments passed to `prowler iac` | No | — |
| `github_token` | GitHub token for scanning private repositories | No | — |

## Outputs

| Output | Description |
|--------|-------------|
| `exit_code` | Prowler scan exit code (`0` = no findings, non-zero = findings detected) |
| `results_directory` | Path to the directory containing scan results |
| `critical_count` | Number of critical severity findings |
| `high_count` | Number of high severity findings |
| `medium_count` | Number of medium severity findings |
| `low_count` | Number of low severity findings |
| `total_findings` | Total number of findings |

---

## PR Annotations

When `show_annotations` is enabled (the default), findings appear as inline annotations directly on the pull request's **Files changed** tab:

- **Critical** and **High** findings appear as errors
- **Medium** and **Low** findings appear as warnings

Each annotation includes the finding title, affected resource, and remediation guidance.

<p align="center">
  <img src="images/annotations-example.png" alt="Inline annotations on a pull request" width="800" />
</p>

## Prowler Cloud Integration

[Prowler Cloud](https://prowler.com) provides a centralized dashboard to track IaC findings alongside runtime cloud security posture. To enable:

1. Sign up at [prowler.com](https://prowler.com)
2. Go to **Profile > Account > API Keys** and create a new key
3. Add the key as a GitHub Actions secret (`PROWLER_CLOUD_API_KEY`)
4. Set `push_to_cloud: "true"` and `api_key: ${{ secrets.PROWLER_CLOUD_API_KEY }}`

Results appear in the Prowler Cloud dashboard under the IaC provider, tagged with your repository URL.

---

## Advanced Examples

### Scan only Terraform files with vulnerability detection

```yaml
- uses: prowler-cloud/prowler-iac-action@v1
  with:
    scan_path: "./terraform"
    scanners: "misconfig secret vuln"
    severity: "critical high"
    fail_on_severity: "high"
```

### Scan a remote repository

```yaml
- uses: prowler-cloud/prowler-iac-action@v1
  with:
    scan_repository_url: "https://github.com/org/infra-repo"
    github_token: ${{ secrets.GITHUB_TOKEN }}
```

### Exclude test fixtures from scanning

```yaml
- uses: prowler-cloud/prowler-iac-action@v1
  with:
    scan_path: "."
    exclude_path: "test/fixtures,examples/demo"
```

### Pin versions for reproducible builds

```yaml
- uses: prowler-cloud/prowler-iac-action@v1
  with:
    scan_path: "."
    prowler_version: "5.0.0"
    trivy_version: "v0.58.2"
```

---

## Troubleshooting

| Issue | Solution |
|-------|----------|
| `trivy: command not found` | The action installs Trivy automatically. If using a custom runner, ensure `curl` and `sudo` are available. |
| `prowler iac` returns no results | Verify your `scan_path` contains supported IaC files. Try running `prowler iac --scan-path . --scanners misconfig secret` locally. |
| SARIF upload fails | Ensure `permissions: security-events: write` is set in your workflow. |
| Push to cloud fails | Verify your API key starts with `pk_` and is correctly stored in GitHub Secrets. |
| Annotations not showing | Annotations only appear on `pull_request` events. Verify `show_annotations: "true"`. |

---

## License

This action is licensed under the [Apache License 2.0](LICENSE).

## Contributing

Contributions are welcome! Please open an issue or submit a pull request.

## Resources

- [Prowler Documentation](https://docs.prowler.com)
- [Prowler GitHub Repository](https://github.com/prowler-cloud/prowler)
- [Prowler Cloud](https://prowler.com)
- [Getting Started with IaC Provider](https://docs.prowler.com/user-guide/providers/iac/getting-started-iac)
