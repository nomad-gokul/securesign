# Deploying the API on AWS (EC2, free tier)

One small EC2 instance runs PostgreSQL, the auth service, the signing service and Caddy. Caddy gets a free Let's Encrypt certificate automatically. The instance's public IP gives a hostname through [sslip.io](https://sslip.io) (`13.233.10.20` becomes `13-233-10-20.sslip.io`), so no domain purchase is needed.

## Steps (about 10 minutes)

1. **Launch an instance.** In the EC2 console, choose *Launch instance*:
   - AMI: **Ubuntu Server 24.04 LTS**
   - Type: **t3.micro** or **t2.micro** (free-tier eligible)
   - Security group: allow **SSH (22)** from your IP, and **HTTP (80)** and **HTTPS (443)** from anywhere
   - Storage: the default 8 GB is enough
2. **Run the setup script.** Connect with *EC2 Instance Connect* (browser SSH) and run:
   ```bash
   curl -fsSL https://raw.githubusercontent.com/nomad-gokul/securesign/main/deploy/aws/setup.sh | sudo bash
   ```
   The script installs Docker, generates all secrets into `/opt/securesign/deploy/aws/.env` (root-only), builds the images and starts the stack. At the end it prints the API URL.
3. **Connect the frontend.** In the GitHub repo, open *Settings → Secrets and variables → Actions → Variables* and add `API_URL` with the URL the script printed (for example `https://13-233-10-20.sslip.io`). Then run the *Deploy frontend to GitHub Pages* workflow again.
4. **Check it works:** `https://<API_DOMAIN>/auth/healthz` should return `{"status":"ok","service":"auth"}`.

To update after a push, run `sudo bash /opt/securesign/deploy/aws/setup.sh` again. Your secrets and data are kept.

## Notes

- The relying-party ID is `nomad-gokul.github.io`. Passkeys created on the demo work only on that origin.
- Use an **Elastic IP** if you plan to stop and start the instance; otherwise the public IP (and the sslip.io hostname) changes.
- Keep `.env` safe. If you lose `KEY_ENCRYPTION_KEY`, every stored signing key becomes undecryptable.
