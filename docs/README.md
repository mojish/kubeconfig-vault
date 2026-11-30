# Using Kubeconfig Vault

Start with [installation and setup](../README.md#install-and-set-up). Use the sample below to try validation, or jump to [connecting](#connect-with-kubectl-or-freelens), [editing](#edit-and-save), or [recovery](#choose-a-recovery-path).

## Install from downloaded files

The [quick install](../README.md#install-and-set-up) streams the release installer to `sh`. In Bash or Zsh automation, enable `set -o pipefail` first so a curl error also fails the pipeline. To inspect and verify the installer before execution, follow the steps below.

Download the installer, `SHA256SUMS`, and the archive for your OS and processor from the same [GitHub release](https://github.com/mojish/kubeconfig-vault/releases/latest). Keep all three in one directory. You can [verify the downloaded release](#verify-the-downloaded-release) before installation. From the download directory, run:

```sh
sh install.sh --from-dir .
```

The installer checks the archive and installs the binary without a network connection. If you unpack a verified archive by hand, extract the **whole archive** into an empty directory before running `./kubeconfig-vault --version`. The two executable names share the same bytes inside the tar file.

### Verify the downloaded release

Use a current, signed-in GitHub CLI while online. To verify a download from the latest release, open the directory containing just the three files and run

```sh
repo=mojish/kubeconfig-vault
tag=$(gh release view --repo "$repo" --json tagName --jq .tagName) &&
  gh release verify-asset "$tag" install.sh --repo "$repo" &&
  gh release verify-asset "$tag" SHA256SUMS --repo "$repo" &&
  gh release verify-asset "$tag" kubeconfig-vault-*.tar.gz --repo "$repo"
```

If you downloaded a specific version, set `tag` to the tag on its download page. Continue when all three files verify. GitHub checks their bytes against the signed record for that release. You can then move the verified files to the offline machine. [GitHub release verification](https://cli.github.com/manual/gh_release_verify-asset)

## Try a sample kubeconfig

Open the [demo kubeconfig](../examples/kubeconfig.yaml) on GitHub and select **Download raw file**. In the folder where you saved it, run:

```sh
kubeconfig-vault setup --check kubeconfig.yaml
```

Expect **Supported kubeconfig. No files changed.** This checks the local input format without opening a browser, contacting Kubernetes, or creating a vault. The demo names a reserved example domain and contains a dummy token.

For a guided setup, edit, recovery and unlink with one key and no cluster, follow the [one-terminal recovery trial](TRIALS.md#hands-on-trial). To practice enrollment alone, give the demo its own vault:

```sh
demo=$(mktemp -d)
cp kubeconfig.yaml "$demo/config"
kubeconfig-vault --state-dir "$demo/vault" setup "$demo/config"
kubeconfig-vault --state-dir "$demo/vault" status
```

When you finish, run `kubeconfig-vault --state-dir "$demo/vault" stop` to close the demo helper. The demo cannot log in to a cluster. If you are done with the demo, remove only its uniquely labeled `Kubeconfig Vault` credential from your key. For your own kubeconfig, run `kubeconfig-vault setup --check FILE` first. Each user needs either an inline token or both embedded client certificate fields. Certificate fields require complete base64-encoded PEM. A literal `...` is a placeholder. For a private cluster CA, use its real public CA bundle. Leave TLS verification enabled.

## Manage the security-key credential

New setup, import, and backup restore create a discoverable credential. Choose your external security key in the browser prompt. On a compatible YubiKey, look under `localhost` in Yubico Authenticator’s Passkeys list for the `Kubeconfig Vault` label and suffix shown in the browser. Older vaults can still unlock with valid non-discoverable credentials that stay hidden from the list. If an older helper is still running, enrollment asks you to stop it. Run `kubeconfig-vault stop` for the same state directory and retry.

Kubernetes tokens and client private keys remain encrypted on the computer. The YubiKey credential lets the browser use WebAuthn PRF to unlock the vault’s age file key. Deleting the passkey removes that unlock route. Clients can still use Kubernetes credentials they already received, and a verified backup and its offline recovery key still work.

If the browser cancels or fails enrollment, check its prompt for details. The browser may report the same failure for several causes. Before trying again, check that the key supports discoverable credentials, has room for another passkey, and works with your browser’s WebAuthn PRF support. If the key created an entry before a later step failed, the page shows its label. Run `kubeconfig-vault status` for the attempted state directory and confirm the attempt did not create a vault before removing only that labeled entry. Keep credentials for working vaults. [Manage passkeys in Yubico Authenticator](https://docs.yubico.com/software/yubikey/tools/authenticator/auth-guide/fido2.html)

## Connect with kubectl or Freelens

Use kubectl with the same kubeconfig path you selected during setup. A command that contacts the API server asks the helper for credentials. A local command such as `kubectl config current-context` only reads settings and can succeed while the vault is locked.

Freelens can share the same session when it reads the linked file. If it uses an independently imported copy, point its kubeconfig sync at the linked path and reconnect. Approving one client’s request unlocks the helper for the other. [See the client approval page](media/client-unlock.png). The session expires one hour after approval by default. Requests do not extend it.

| What you see | What to do |
| --- | --- |
| An unexpected unlock page | The vault can tell that a local program requested a credential. It cannot tell which app sent it. Approval opens a shared session for local clients. Choose **Decline request** if you did not expect this. Automatic prompts pause for ten minutes. `kubeconfig-vault status` shows the deadline. |
| You return to the browser after approving | A completed page stops checking the helper. If the page was in the background long enough to lose its final confirmation, check kubectl or Freelens for the result. For an unlock, `kubeconfig-vault status` shows whether the session is active. |
| A client reports that its credential is not approved for the cluster | Check that it uses the client path selected during setup. An old copy can refer to a previous credential ID, server, or TLS configuration. A locked helper rejects these stale requests before opening the browser. |
| The browser’s security-key prompt was dismissed | Automatic requests can retry after 30 seconds. Run `kubeconfig-vault unlock` to retry immediately. |
| Yubico Authenticator has no entry for the vault | Check the intended YubiKey and the `localhost` entries. An older vault can unlock successfully with a hidden credential. |
| A running client still works just after `lock` | The helper clears its session immediately. It asks clients to fetch credentials again within 60 seconds, or sooner if the session or a recognized credential expires. A client that honors this deadline can keep using its cached credential until refresh. A copied token or private key can still work for as long as the API server accepts it. An established watch, port-forward or shell can also stay connected. For urgent containment, contact the cluster administrator. |

## Edit and save

Switch contexts and namespaces with the usual `kubectl config use-context NAME` and `kubectl config set-context --current --namespace NAME`. To change a token, server address, certificate or user mapping, edit the encrypted source through the helper.

Saving keeps the client's selected context and namespaces when the edit leaves those choices alone. If you remove the context currently selected in your client, the client switches to the saved source's `current-context`. An explicit selection in your edit takes precedence.

```sh
kubeconfig-vault edit
```

Approve the unlock, make your changes, save, and close the editor. The helper verifies the changes and removes the plaintext edit after a successful save. It prints **Changes encrypted and verified.** Closing an unchanged edit normally prints **No changes.** Vault uses `VISUAL`, then `EDITOR`, then `vi`. Choose an editor that waits until you close the file and disable any plaintext backup copies it makes.

For a separate unlock → edit → lock workflow, run `kubeconfig-vault config unlock`. Get the filename with `kubeconfig-vault path edit`, open it in your editor, and close the editor before running `kubeconfig-vault config lock`. If you intentionally changed a cluster address, TLS trust, or user mapping, review the edit before running `kubeconfig-vault config lock --accept-connection-changes`.

### If a save is interrupted

Run `kubeconfig-vault status`. An open edit is plaintext and can survive a crash, logout, or `lock`. If the editor exited early or the YAML is invalid, use `kubeconfig-vault path edit` to locate your working file. Open that file in your editor, fix and save it, close the editor, then run `kubeconfig-vault config lock`. Syntax errors are reported before another security-key prompt. The last encrypted generation stays usable while you correct the edit.

If the helper stopped while you were waiting to approve the save, `status` can still show the open edit. A backup taken at that point contains the last completed save. Close the editor and retry `kubeconfig-vault config lock`. It starts the helper and requests fresh approval.

If status lists an interrupted-save path, preserve any changes you need from **each** listed file in a private location. `kubeconfig-vault config discard` deletes the working copies. You can then unlock a fresh edit and apply the changes you preserved.

## Back up your latest changes

```sh
kubeconfig-vault backup cluster-backup.age
kubeconfig-vault recover cluster-backup.age --check
```

Choose a new filename for each backup. The first command copies the current encrypted save. The second prompts for your recovery key with input hidden and checks that it can decrypt the backup. Store the backup away from the laptop and the private key separately. The encrypted rollback beside your kubeconfig holds the **original** from setup. Later saves are included in a **new backup**.

After saving an edit, run `kubeconfig-vault backup --compare cluster-backup.age` to see whether your backup matches the current encrypted save. A difference can also mean you selected a backup from another vault. Comparison works while locked and compares only saved changes. Use `kubeconfig-vault recover cluster-backup.age --check` when you want to verify your offline key can decrypt the file.

## Choose a recovery path

| What happened | Action |
| --- | --- |
| The generated client file was deleted, but your kubeconfig still links to the vault | Run `kubeconfig-vault status`. If it suggests `kubeconfig-vault config repair`, run it and approve with the security key. This restores the last encrypted save. Select your context or namespace again if you changed it afterward. |
| You have a new laptop | Install the CLI. In an unused state directory, run `kubeconfig-vault restore cluster-backup.age`. Use the offline key and enroll the security key you want to use. Then run `kubeconfig-vault config link` at the intended client path. |
| You lost the security key or want a discoverable credential for an older vault | Use [a separate vault and client path](#replace-a-lost-security-key-or-switch-to-a-discoverable-credential) to test the replacement. |
| You need a portable plaintext copy and have the offline key | Run `kubeconfig-vault recover cluster-backup.age --out recovered-config`. Choose a new file. The output contains live credentials and embedded CA certificates. |
| You still have the YubiKey and want a plaintext copy of the latest save | Run `kubeconfig-vault export latest-config` and approve fresh authentication. Use a new output filename. |

Only restore a backup from storage you trust. If the encrypted generation or its metadata is unavailable, follow the action printed by `status`. Repair is limited to a missing generated client file. [Status and repair details](INTERFACE.md#status-and-repair)

### Replace a lost security key or switch to a discoverable credential

A newly enrolled credential has its own PRF secret. Editing `metadata.json` cannot convert an existing vault. Create a current encrypted backup with `kubeconfig-vault backup cluster-backup.age` and verify it with `kubeconfig-vault recover cluster-backup.age --check`. If the original vault is unavailable, verify the most recent trusted backup you have. Use its offline key and the security key you want to enroll. Pick unused paths for both the new vault and its client file:

```sh
new_vault="$HOME/.kcv-replacement"
new_config="$HOME/.kube/config-replacement"
kubeconfig-vault --state-dir "$new_vault" restore cluster-backup.age
kubeconfig-vault --state-dir "$new_vault" config link --kubeconfig "$new_config"
kubectl --kubeconfig "$new_config" get namespaces
```

During `restore`, select the intended external key to enroll a new discoverable credential. Use a read-only kubectl command your account is allowed to run. Then create and verify a fresh backup from the new state directory:

```sh
kubeconfig-vault --state-dir "$new_vault" backup replacement-backup.age
kubeconfig-vault --state-dir "$new_vault" recover replacement-backup.age --check
```

Keep the old vault and its working credential until the new client access and backup are verified. You can then set `KUBECONFIG` to the new client path in your shell or select it in Freelens.

## Undo setup

Close kubeconfig editors and quit clients that may request credentials. If you want to keep edits made since setup, make a current backup or export first. Then run:

```sh
kubeconfig-vault config unlink
```

Approve with your YubiKey. For a client that had an original file, the helper restores its exact pre-setup bytes as a private **plaintext** kubeconfig. For a client linked at a previously empty path, it removes the managed link. If you selected a custom file, pass `--kubeconfig FILE`. Keep the vault and its encrypted rollback together until unlink succeeds.

If unlink stops after replacing the client, close your editor and retry. Vault asks for approval, compares the restored file with the encrypted original, and flushes the matching file to disk before deleting the rollback. If the file changed, both copies are preserved. If only the completion receipt remains, the retry removes it without another prompt. Unlink can also restore from an intact rollback if the generated client file is missing and the vault's security-key metadata is available.

If a killed writer left a `.lock` file, follow the [client lock guidance](INTERFACE.md#setup-and-client-files) before retrying. An alias and its resolved target can each have a lock.

## Start again with a fresh vault

Close kubectl, Freelens, and any open editor. Save or discard an unfinished edit. To keep changes made since setup, first run `kubeconfig-vault backup before-reset.age` and keep the backup and its offline recovery key outside the vault directory.

```sh
kubeconfig-vault reset
kubeconfig-vault setup
```

Type `reset` to confirm permanent deletion of all local generations. If setup linked a client, reset first restores its exact original plaintext kubeconfig, which may request security-key approval. A link at a previously empty path is removed. For a custom client, pass the same file to both commands. If you linked several clients, run `kubeconfig-vault config unlink --kubeconfig FILE` for each additional client first.

Reset also stops the helper. You can run it again after an interruption. Separate backups still work with their recovery key. The executable stays installed. The discoverable credential on your security key also stays there. Fresh setup enrolls a new one.

[All commands and supported inputs](INTERFACE.md) · [Where keys and credentials live](ARCHITECTURE.md) · [Contributor guide](DEVELOPMENT.md)
