# gh-broker audit detector

The detector reads classic branch protection, effective rules, and repository rulesets for default branches. The C5 gate passes when all nine repositories require a pull request and no GitHub App can bypass that requirement. The public repository names are baked into `ghbroker/constants.py`. The detector reads protection only for that allowlist. Changing it requires a reviewed code change and a new image digest.

```sh
python -m ghbroker.detector --key PATH --app-id-file PATH --installation-id-file PATH
```

Supply each flag exactly once. Use separate files for the App private key, App ID, and installation ID. The detector accepts group-readable files such as `0440` and requires that other users have no access. No environment variable configures the detector. Startup refuses any configured token, host, proxy, or certificate override from the detector's environment denylist.

The GitHub App needs **Administration (read)** and **Metadata (read)**. The detector requests exactly those permissions, contacts `https://api.github.com`, and verifies revocation of the installation token after the run.

| Exit | Meaning |
| --- | --- |
| `0` | All nine repositories pass, readback stayed within the caps, and revocation was verified. |
| `1` | The gate failed, the run was incomplete, or revocation could not be verified. |
| `2` | Startup refused. A single reason line is written to stderr. |

Each stdout line is a compact JSON event.

| Event | Contents |
| --- | --- |
| `start` | Detector version and start time. |
| `files` | Credential file modes and numeric ownership. |
| `installation` | Account, repository selection, and granted token permissions. |
| `repo` | Default-branch protection, rules, rulesets, and gate result for one repository. |
| `revoke` | Whether GitHub confirmed token revocation. |
| `summary` | Repository state counts, extra repository count, cap status, and exit code. |

CI publishes the image with an attested digest. Pin that digest. The repository omits deployment details by design, and CI scans for them.
