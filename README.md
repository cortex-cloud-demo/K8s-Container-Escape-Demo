# Code-to-Cloud-to-SOC — K8s Container Escape Demo

Full attack chain demo on AWS EKS — from Spring4Shell RCE to container escape to cluster takeover — with automated detection by Cortex XDR and incident response via Cortex playbooks + AWS Lambda containment.

6 attack steps, 14+ Cortex XDR issues generated, automated containment via playbooks. Shift-left scanning with CortexCLI (CWP + IaC/SCA).

Everything is orchestrated from a **web dashboard** with a **Docker toolbox container** for portability (no local tool install required).

## Demo Video

https://github.com/user-attachments/assets/be352d10-b865-4da2-a20d-8689d79344bd

## Architecture

```
┌─────────────────────────── LOCAL MACHINE ──────────────────────────┐
│                                                                     │
│  Flask Dashboard (app.py)  <── run.sh ──>  Browser :5555            │
│       │                                                             │
│       │ docker exec                                                 │
│       v                                                             │
│  ┌────────────────────────────────────────────────────────────────┐ │
│  │  Runner Toolbox Container (Ubuntu 24.04)                       │ │
│  │  Terraform │ kubectl │ AWS CLI │ Helm │ Docker │ CortexCLI │ Node.js │ │
│  │  /project mounted │ Docker socket │ tfstate local              │ │
│  └────────────────────────────────────────────────────────────────┘ │
└─────────────────────────────────────────────────────────────────────┘
         │                    │                      │
         v                    v                      v
   ┌── AWS Cloud ──┐   ┌── Cortex Cloud ──┐   ┌── Attack ──┐
   │ EKS + Lambda  │   │ XSIAM + Agent    │   │ Steps 1-6  │
   │ ECR + IAM     │   │ Playbooks + XQL  │   │ via webshell│
   └───────────────┘   └──────────────────┘   └────────────┘
```

## Quick Start

### Prerequisites

The goal is **zero local CLI install** — everything except Docker and Python runs inside the toolbox container.

**On your machine (host):**

| Requirement | Min version | Purpose | Notes |
|-------------|-------------|---------|-------|
| **Docker Desktop** | 23+ | Runs the toolbox container, builds & pushes the image | Must be **running**, with the Docker socket exposed at `/var/run/docker.sock`. BuildKit (default in 23+) handles the cross-arch `linux/amd64` build. |
| **Python** | 3.9+ | Dashboard (Flask) — `run.sh` auto-creates a venv | Pre-installed on macOS/most Linux |
| `bash` + `curl` | — | Launch script + attack scripts (run locally) | Native on macOS/Linux/WSL2 |
| `git` | — | Clone the repo (build metadata, optional) | — |

**Accounts (for the cloud demo):**

| Account | Purpose | Required |
|---------|---------|----------|
| **AWS** | Infrastructure provisioning — EKS/ECR/IAM/Lambda (admin creds for bootstrap) | EKS & RKE2 modes |
| **Cortex XSIAM** | Detection, playbooks, CWP/IaC scanning, onboarding | Optional (for the SOC side) |

> [!NOTE]
> **No local install of `terraform`, `kubectl`, `aws`, `helm`, `cortexcli`, or `node.js` is required** — they all live in the toolbox container and are invoked via `docker exec`. The dashboard automatically routes every cloud command into the toolbox (`aws`, `kubectl`, `terraform`, image build/push, onboarding…). The attack scripts only use `curl` locally; their `kubectl`/`aws` calls execute **remotely** on the compromised pod.
>
> If Docker is **not** available, the app falls back to running commands directly on the host — in that case the CLI tools above must be installed locally.

### 1. Clone & Launch

```bash
git clone https://github.com/cortex-cloud-demo/K8s-Container-Escape-Demo.git
cd K8s-Container-Escape-Demo/dashboard
./run.sh
```

This will:
1. Create a Python virtual environment and install dependencies
2. Detect your OS/arch (macOS arm64/Intel, Linux, Windows WSL2)
3. Build the **Runner Toolbox** Docker container (background)
4. Start the dashboard on **http://localhost:5555**

### 2. Configure Credentials

**AWS** — Click **AWS > Configure** and enter credentials (or paste `export AWS_*` commands):
- Access Key ID, Secret Access Key, Session Token (optional), Region

**Cortex** — Click **CORTEX > Configure**:
- API Base URL, API Key ID, API Key

**GCP** (GCP mode only) — Click **GCP > Configure** and paste the Service Account JSON key.

**GitHub** (pipeline builds) — Click **GITHUB > Configure**: target `owner/repo`, optional ref, and a fine-grained token (Actions: read/write, Contents: read). See [Pipeline-driven build](#pipeline-driven-build-code-to-cloud-traceability).

**Onboarding (phase 1)** — connect the prerequisites to the target Cortex tenant directly from the dashboard:
- **AWS Onboarding** / **GCP Onboarding** — *Test* checks if the account/project is already onboarded; *Onboard* deploys the Cortex CloudFormation / connection.
- **VCS Onboarding** — *Verify* shows repo + GitHub App install link; *Onboard* registers the repo in Cortex **Code Security** (`cortexcli code scan --repo-id`). The one-time GitHub App install stays a click in the Cortex console (it is a browser OAuth flow).

> Azure is **out of scope** — the dashboard supports AWS and GCP only.

### 3. Deploy Infrastructure

Click **INFRA > Apply** — deploys in 2 phases via the Runner Toolbox:
1. **Infrastructure**: VPC, EKS cluster (AL2023), ECR, IAM users/roles
2. **Lambda**: Containment function, IAM invoker role, EKS access entry

### 4. Build & Deploy

| Step | Button | Action |
|------|--------|--------|
| Connect | **Connect** | Generate kubeconfig for EKS |
| Build | **Build & Push** | Docker build (linux/amd64) + push to ECR |
| Build | **Get ECR URI** | Resolve the full ECR repository URI (from terraform output) and copy it to the clipboard — ready to paste into the manual ECR pipeline inputs |
| Build | **Trigger Pipeline** | Dispatch the GitHub Actions build (ECR *or* GAR), wait for it, resolve the image **digest** — see below |
| Deploy | **Deploy** | K8s manifests: privileged pod + LoadBalancer (default ECR/AR image, `:latest`) |
| Deploy | **Deploy pipeline image** | Deploy the exact image the pipeline built, pinned by `@sha256:` digest (best for code-to-cloud traceability) |
| Deploy | **Custom image** | Same deploy, but prompts for a custom container image to run instead of the default |

> **Custom image flow:** click **Get ECR URI** to grab the repository URI, run the
> *"Build & Scan Image → ECR (Dashboard)"* GitHub Actions workflow (paste the URI + AWS
> creds as inputs), then **Deploy → Custom image** with that image reference.

#### Pipeline-driven build (code-to-cloud traceability)

> 📘 **Full guide with AWS & GCP examples and sequence diagrams:** [`pipeline/README.md`](pipeline/README.md)

For a faithful **Code → Cloud → SOC** trace (same image across repo, registry and
runtime), build the image from the repo's CI pipeline instead of the local
**Build & Push** button. The dashboard can drive this end-to-end:

1. **Settings → GitHub Pipeline → Configure** — set the target `owner/repo`
   (defaults to your git remote), an optional ref/branch, and a **fine-grained
   GitHub token** scoped to that repo with **Actions: read & write** and
   **Contents: read**. Click **Test** to validate.
2. **Build → Trigger Pipeline** — dispatches the manual-input workflow matching
   the active infra mode (`02-ecr-manual-build-push-image.yml` for EKS/ECR,
   `02-gcp-manual-build-push-image.yml` for GCP/GAR). The dashboard passes the
   registry coordinates + cloud credentials as workflow inputs (no repo secrets
   required), polls the run to completion, and resolves the resulting image
   **digest** from the registry.
3. **Deploy → Deploy pipeline image** — deploys `…@sha256:<digest>` so the
   running container, the registry image and the build commit share one identity.
   The **Code → Cloud → SOC** tab then pivots from a runtime alert back to the
   exact commit and Dockerfile.

> [!IMPORTANT]
> `workflow_dispatch` via the API only works when the workflow file exists on the
> repo's **default branch**. Fork this repo (into a GitHub org **onboarded in
> Cortex Cloud**) and ensure these workflows are on its default branch before
> dispatching.
>
> Manual-workflow inputs (cloud credentials) are visible in the Actions run's
> parameter panel — they are **not** secrets. Use short-lived, scoped keys and
> rotate them after the run. AWS **session tokens are not passed** to the ECR
> workflow; use access-key/secret credentials for pipeline builds.

### 5. AppSec — Shift-Left Scanning

| Scan | Button | Target | What it detects |
|------|--------|--------|-----------------|
| **CWP Image** | Scan Image | Container image | Vulnerabilities, malware, secrets, SBOM |
| **IaC** | Terraform | terraform-infra/ | Terraform misconfigurations |
| **K8s** | K8s | k8s/ | K8s manifest security issues |
| **SCA** | SCA | app/ | Vulnerable dependencies (Spring4Shell) |
| **Full** | Scan All | Entire repo | All of the above + secrets detection |

All scans run via **CortexCLI** inside the Runner Toolbox container (downloaded dynamically from Cortex tenant).

### 6. Run Attack Chain

| Step | Button | MITRE | What it does |
|------|--------|-------|-------------|
| Step 1 | **Exploit** | T1190, T1505 | Spring4Shell RCE — deploy JSP webshell |
| Step 2 | **Escape** | T1611, T1552 | Container escape — nsenter, mount, chroot, IMDS |
| Step 3 | **Takeover** | T1078, T1552 | Cluster takeover — SA token, all secrets/pods/nodes |
| Step 4 | **Scan** | T1610, T1613 | K8s scanning — deepce, kube-hunter, RBAC enum |
| Step 5 | **Deploy** | T1105, T1059 | Malware — WildFire ELF, reverse shell, cryptominer |
| Step 6 | **Move** | T1021, T1550 | Lateral movement — SSH, rogue pod, IMDS theft |

Or use **Run Full Demo** (or click **Run Attack** in the diagram) to execute all 6 steps automatically. The Overview diagram animates in real-time — red flows show the attack path, green flows show Cortex detection and response.

After completion, click **"Analyze / Forensic and take action in Cortex XSIAM"** to open the Cortex console directly on the Cases page.

### 7. Deploy Cortex Response

| Step | Button | Action |
|------|--------|--------|
| Lambda | **Deploy** | Redeploy containment Lambda (if needed) |
| Scripts | **Deploy All** | Push 4 automation scripts to Cortex |
| Playbooks | **Deploy All** | Push 3 playbooks to Cortex |
| Policy | **Import** | Create prevention profiles via API |

### 8. Cleanup

Click **Destroy All** — automatically cleans up K8s resources (LB, ENIs, EIPs), destroys Lambda, then destroys infrastructure.

## Dashboard Tabs

| Tab | Color | Purpose |
|-----|-------|---------|
| **Code to Cloud to SOC** | Green | Unified diagram showing the 3 phases (Code → Cloud → SOC) with narrative and feedback loop |
| **Cloud / Runtime Security** | Purple | Interactive architecture diagram with live attack/detection/response animations. Default view during attacks |
| **AppSec** | Cyan | Interactive diagram for CWP image scanning and IaC/SCA code scanning with clickable scan targets |
| **Terminal** | — | Command output for all operations + remote webshell |
| **kubectl** | — | Interactive kubectl with shortcuts (nodes, pods, secrets, kill pods) |
| **Cortex** | — | Playbook flow visualization + script/playbook deployment |
| **SOC Live** | Red | Real-time Cortex XDR alerts, MITRE ATT&CK heatmap, detection timer |
| **Code** | Cyan | Shift-left: CVE details, K8s misconfigurations, IaC findings with fixes |
| **Security Radar** | Cyan | Before/after security posture comparison (6-axis spider chart) |
| **Architecture** | Cyan | Platform architecture diagram (dashboard, toolbox, AWS, Cortex) |

## Cortex XDR Issues Generated

The 6 attack steps generate **14+ issues** in Cortex XDR:

| Issue | Severity | MITRE | Triggered by |
|-------|----------|-------|-------------|
| Local Threat Detected (x3) | HIGH | — | Webshell JSP creation |
| Evasion Technique | HIGH | T1059.004 | Base64 script decode + exec |
| Local Analysis Malware | HIGH | — | Malicious file detected |
| Container Image immutability (x2) | MEDIUM | T1118 | curl/kubectl installed (drift) |
| Kubernetes nsenter escape | LOW | T1611 | nsenter container escape |
| Possible data obfuscation (x3) | LOW | T1140 | Base64 usage in pod |
| kubectl execution in pod | LOW | T1134 | kubectl with SA token |
| UNIX LOLBIN rare host | LOW | T1071 | curl to dl.k8s.io |
| Uncommon service started | LOW | T1543 | Service via nsenter |

## Runner Toolbox

The toolbox is a Docker container (Ubuntu 24.04) with all CLI tools, **auto-built at startup**:

| Tool | Version | Purpose |
|------|---------|---------|
| Terraform | 1.9.8 | Infrastructure provisioning (EKS, VPC, Lambda) |
| kubectl | 1.29 | Kubernetes management |
| AWS CLI | v2 | AWS API operations (ECR, STS, EKS) |
| Helm | 3.17 | Chart deployments (XDR agent) |
| Node.js | 22 | Required by CortexCLI for code scanning |
| Docker CLI | latest | Build, push, image scan (via mounted socket) |
| CortexCLI | latest | CWP image scan + IaC/SCA code scanning (downloaded from tenant) |

**CortexCLI** is downloaded dynamically from your Cortex tenant at runtime — no manual install needed.

**Portability:**
- macOS Apple Silicon (arm64) + Intel (amd64)
- Linux (amd64/arm64)
- Windows (WSL2)
- Fallback: runs without Docker (tools must be installed locally)

**Volumes mounted:**
- `/project` — source code + terraform state (local)
- `/var/run/docker.sock` — Docker engine access
- `~/.aws` — AWS credentials (read-only)

## IaC Tagging (Yor)

All Terraform resources are tagged with [Yor](https://github.com/bridgecrewio/yor) for traceability:

| Tag | Description |
|-----|-------------|
| `yor_trace` | Unique resource trace ID |
| `yor_name` | Resource name |
| `git_repo` | Repository name |
| `git_org` | GitHub organization |
| `git_file` | Source file path |
| `git_commit` | Last commit hash |
| `git_last_modified_at` | Last modification date |
| `git_last_modified_by` | Last author |

Run `yor tag -d .` to update tags after changes.

## Infrastructure Mode

Pick the target cluster in **Settings > MODE** before clicking `INFRA > Apply` :

| Mode | What gets provisioned | Use it for |
|------|-----------------------|------------|
| **EKS** (default) | Full demo: EKS + ECR + VPC + S3 + Lambda (`terraform-infra/` + `terraform-lambda/`) | The complete Code→Cloud→SOC demo with Lambda containment and Cortex CSPM/CDR on AWS |
| **RKE2 (AWS)** | Single-node RKE2 on an EC2 in AWS (`terraform-rke2/`) — VPC + Ubuntu 22.04 + RKE2 + ingress-nginx (NodePort 30080). Auto-configures BYOC at the end. | Demos on a vanilla-style K8s (RKE2) without the EKS-specific surface |
| **BYOC** | Nothing — you bring your own cluster | Plug in an existing K8s cluster by pasting the kubeconfig |

### RKE2 mode

1. **Settings > MODE > RKE2 (AWS)**
2. **INFRA > Apply** — provisions the EC2 (~5-7 min) then waits for cloud-init to push the kubeconfig into SSM Parameter Store. The dashboard auto-fetches the kubeconfig, writes it to `dashboard/.kubeconfig-byoc`, and pre-fills `app_host=<EIP>:30080` + `image_url=chrisley75/k8s-escape-demo-vuln-app:1.0.0`.
3. **Deploy** — applies the vulnerable manifests through the existing ingress-nginx.
4. **Run the 6 attack steps** as usual — they target `http://<EIP>:30080/app/greeting`.
5. **Destroy** — `terraform destroy` on `terraform-rke2/` and the BYOC mapping is cleared.

In RKE2 mode the EKS-only cards (Build & Push ECR, Lambda containment, AWS Onboarding) are hidden to keep the UI clean.

### BYOC mode (manual)

1. **Settings > MODE > BYOC**
2. **Settings > BYOC > Configure**
3. Paste kubeconfig content
4. Set the application host (`<ip>:<port>`) and the container image URL
5. Skip the infrastructure steps and go straight to Deploy + Attack.

## Components

| Component | Description |
|-----------|-------------|
| **Dashboard** | Flask web UI — orchestrates infra, attack, response, security radar |
| **Runner Toolbox** | Docker container with terraform, kubectl, aws, helm, cortexcli, node.js |
| **EKS Cluster** | AWS managed K8s on AL2023 with GP3 volumes |
| **Vulnerable App** | Spring Boot with CVE-2022-22965 on Tomcat 9 |
| **Lambda** | Containment function — STS auth to EKS API |
| **Cortex Scripts** | 4 automation scripts (triage, containment, forensic, threat hunt) |
| **Cortex Playbooks** | 3 playbooks (containment, forensic analysis, search similar events) |
| **CortexCLI CWP** | Container image scanning (vulnerabilities, malware, secrets) |
| **CortexCLI Code Security** | IaC + SCA + secrets scanning for Terraform, K8s manifests, and app code |

## Project Structure

```
.
├── dashboard/
│   ├── app.py                    # Flask API + task manager + toolbox routing
│   ├── run.sh                    # Launch script (venv + toolbox build + flask)
│   ├── requirements.txt
│   ├── templates/index.html      # Dashboard UI (SVG diagrams, 10 tabs)
│   └── static/
│       ├── css/style.css         # Dark/light theme
│       └── js/app.js             # Kill chain, SOC live, architecture, AppSec
├── .github/workflows/            # CI: build/push image (ECR/GCP), deploy app
│   └── 02-ecr-manual-build-push-image.yml  # Manual ECR build/push (URI + AWS creds as inputs)
├── Dockerfile                    # Vulnerable app (Maven + Tomcat 9)
├── Dockerfile.toolbox            # Runner toolbox (Ubuntu 24.04, all CLI tools)
├── terraform-infra/              # VPC, EKS, ECR, IAM (local tfstate, Yor tags)
├── terraform-lambda/             # Lambda, IAM invoker, EKS access (local tfstate, Yor tags)
├── lambda/containment/           # Lambda handler (STS + K8s API)
├── cortex-scripts/               # 4 automation scripts (.py + .yml)
├── cortex-policy/                # Prevention profiles exports
├── playbook/                     # 3 playbook YAMLs
├── app/                          # Spring4Shell vulnerable app (Java/Maven)
├── k8s/                          # K8s manifests (namespace, SA, deployment)
├── attack/                       # 6 attack scripts + remote shell
│   ├── 01-exploit-rce.sh         # Spring4Shell RCE (/bin/sh -c webshell)
│   ├── 02-container-escape.sh    # nsenter, mount, chroot, IMDS
│   ├── 03-cluster-takeover.sh    # SA token, kubectl via upload
│   ├── 04-k8s-scanning.sh       # deepce, kube-hunter, peirates sim
│   ├── 05-deploy-malware.sh     # WildFire ELF, reverse shell, cryptominer
│   ├── 06-lateral-movement.sh   # SSH, rogue pod, IMDS, cross-namespace
│   └── remote_shell.sh
└── docs/                         # Architecture diagrams, pitch, PowerPoint
```

## Demo Features

| Feature | Description |
|---------|-------------|
| **Code to Cloud to SOC Tab** | Unified 3-phase diagram: Code (shift-left) → Cloud (attack) → SOC (response) with feedback loop |
| **Run Full Demo / Run Attack** | One-click: execute all 6 attack steps with live diagram animation |
| **Live Architecture Diagram** | Interactive SVG — animated attack flows (red), detection (green), particles traveling along paths |
| **AppSec Tab** | Interactive diagram for CWP image scan + IaC/SCA code scan with clickable targets and dynamic results |
| **SOC Live** | Real-time Cortex XDR alert feed + MITRE ATT&CK heatmap |
| **Code (Shift-Left)** | CVE + K8s misconfigurations with severity and fixes |
| **Security Radar** | Before/after spider chart (6 security axes) |
| **CortexCLI CWP** | Container image scanning with results link to Cortex Cloud inventory |
| **CortexCLI IaC/SCA** | Terraform + K8s + app code scanning with results link to Cortex Cloud AppSec |
| **Cortex Console Links** | Click on diagram elements to open Cortex console (Dashboard, Cases, AppSec, Container Images) |
| **Architecture Tab** | Platform architecture (dashboard, toolbox, AWS, Cortex) |
| **Yor IaC Tags** | Terraform resources tagged with git traceability (yor_trace, git_repo, git_commit) |
| **Theme Toggle** | Dark / Light / Auto mode (persisted) |
| **AWS Paste Import** | Paste `export AWS_*` commands to auto-fill credentials |
| **BYOC Mode** | Bring Your Own Cluster — skip infra, use existing K8s |
| **Custom Image Deploy** | Deploy the vuln app from an arbitrary container image (prompt), overriding the default ECR/AR image |
| **Get ECR URI** | One-click resolve + copy of the ECR repository URI for the manual ECR build/push pipeline |
| **Manual ECR Pipeline** | `workflow_dispatch` GitHub Action that builds & pushes to ECR using an ECR URI + AWS creds passed as inputs |
| **Runner Status** | Live toolbox container status indicator in header |
| **Credential Persistence** | Credentials saved locally and auto-loaded on restart |

## CLI Alternative

```bash
export HOST=<LB_HOSTNAME>
./attack/01-exploit-rce.sh
./attack/02-container-escape.sh
./attack/03-cluster-takeover.sh
./attack/04-k8s-scanning.sh
./attack/05-deploy-malware.sh
./attack/06-lateral-movement.sh

# Cleanup
kubectl delete namespace vuln-app
kubectl delete clusterrolebinding vuln-app-cluster-admin
cd terraform-lambda && terraform destroy -auto-approve
cd terraform-infra && terraform destroy -auto-approve
```
