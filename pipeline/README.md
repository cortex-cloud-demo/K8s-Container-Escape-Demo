# Pipeline-driven build — Code → Cloud → SOC

Ce guide explique comment **builder l'image applicative via la pipeline CI** (GitHub
Actions) **pilotée depuis le dashboard**, puis la **déployer par digest** pour obtenir
une traçabilité bout-en-bout : même image dans le **repo de code**, dans le **registry**
(ECR / Artifact Registry) et dans le **runtime** (cluster), reliée par le **digest
`sha256`** et les **labels OCI** de commit.

> Périmètre : **AWS (EKS/ECR)** et **GCP (GKE/GAR)**. Azure n'est pas couvert.

---

## 1. Pourquoi la pipeline plutôt que le bouton « Build & Push » ?

| | Build local (bouton *Build & Push*) | Build pipeline (*Trigger Pipeline*) |
|---|---|---|
| Où tourne le build | poste / toolbox | GitHub Actions (CI) |
| Tag poussé | `:latest` (mutable) | `:<commit-sha>` **+** `:latest` |
| Provenance commit | label OCI uniquement | label OCI **+** run CI tracé |
| Déploiement conseillé | `:latest` | **`@sha256:<digest>`** (immuable) |
| Traçabilité code→cloud | partielle | **complète** |

Les deux chemins injectent les mêmes `--build-arg` (`GIT_COMMIT`, `GIT_REPO_URL`,
`BUILD_DATE`) qui deviennent les labels OCI `org.opencontainers.image.revision` /
`.source`. La pipeline y ajoute un **tag par commit** et un **run CI** que Cortex peut
corréler.

---

## 2. Les 3 clés de jointure (ce que Cortex recoupe)

1. **Digest `sha256`** — invariant partagé entre *registry* et *runtime*.
2. **Labels OCI** (`revision`=commit, `source`=repo) — relient l'image au *commit* et au *Dockerfile*.
3. **`--repo-id` / VCS onboardé** — côté *Code Security*.

Builder **une fois** et référencer **partout par digest** = la règle d'or.

---

## 3. Prérequis (Phase 1 — tout depuis le dashboard)

| Carte (sidebar) | Action | Détail |
|---|---|---|
| **AWS** / **GCP Credentials** | Configure + Test | clés cloud (GCP : SA JSON) |
| **Cortex API** | Configure + Test | base URL + API key |
| **GitHub Pipeline** | Configure + Test | voir ci-dessous |
| **AWS/GCP Onboarding** | Verify / Onboard | compte/projet dans Cortex |
| **VCS Onboarding** | Verify / Onboard | `cortexcli code scan --repo-id` + lien GitHub App |

### Token GitHub (fine-grained)

Dans **Settings → GitHub Pipeline → Configure** :

- **Repository** : `owner/repo` (pré-rempli depuis le remote git ; utilise **ton fork**).
- **Ref / branch** : vide = branche par défaut du repo.
- **Token** : *fine-grained PAT* limité à ce repo, avec les permissions :
  - **Actions : Read and write** (dispatcher + lire les runs)
  - **Contents : Read** (checkout)

#### Créer le token (pas à pas)

> Le dashboard affiche aussi ces étapes sous le champ *Token* (bloc **🔑 How to create the token**).

1. Ouvrir **https://github.com/settings/personal-access-tokens/new**
   *(Settings → Developer settings → Fine-grained tokens → Generate new token)*.
2. **Token name** : ex. `k8s-escape-demo-pipeline`.
3. **Resource owner** : l'org/utilisateur **propriétaire du repo** (ex. `cortex-cloud-demo`).
4. **Expiration** : courte (ex. 7 jours) — c'est un token de démo.
5. **Repository access** : *Only select repositories* → sélectionner `K8s-Container-Escape-Demo`.
6. **Permissions → Repository permissions** :
   | Permission | Niveau |
   |---|---|
   | **Actions** | Read and write |
   | **Contents** | Read-only |
   | *Metadata* | Read-only *(ajouté automatiquement)* |
7. **Generate token** → copier la valeur `github_pat_…` → la coller dans le champ *Token* du dashboard.

> [!NOTE]
> Sur un repo appartenant à une **organisation**, un admin peut devoir **approuver** le
> token fine-grained (Organization settings → Personal access tokens) avant qu'il
> fonctionne. Vérifie avec le bouton **Test** du dashboard (doit afficher `default branch`).

> [!IMPORTANT]
> `workflow_dispatch` via l'API ne fonctionne que si le fichier workflow existe sur la
> **branche par défaut** du repo. Assure-toi que `.github/workflows/02-ecr-manual-build-push-image.yml`
> et `.github/workflows/02-gcp-manual-build-push-image.yml` sont présents sur la default
> branch de ton fork.

> [!WARNING]
> Les *inputs* des workflows manuels (identifiants cloud **et clé API Cortex**) apparaissent
> dans le panneau de paramètres du run — ce **ne sont pas** des secrets (ils sont masqués
> dans les logs, pas dans ce panneau). Utilise des clés **courtes et scopées** (clé Cortex
> dédiée à la démo), et révoque-les après. Les credentials AWS temporaires (`ASIA…`) sont
> supportés : le **session token** est transmis.

> [!NOTE]
> **Traçabilité Code-to-Cloud.** Si l'API Cortex est configurée dans le dashboard, le
> workflow scanne l'image **exacte** qu'il vient de construire avec **Cortex CLI**
> (`cortexcli image scan`), **avant** le push. Cortex l'enregistre comme *Build Image*
> rattachée au repo et au run de pipeline ; la même image (même ID) est ensuite vue dans le
> registry puis au runtime, ce qui ferme la chaîne
> **Repository → Pipeline → Image → Registry → Runtime**. Le scan est non bloquant
> (`--soft-fail`, image vulnérable par conception). Sans API Cortex configurée, le scan est
> sauté (avertissement dans le run) et le lien pipeline → image n'est pas créé.

---

## 4. Déroulé en 5 phases

1. **Config & Onboarding** — prérequis ci-dessus (CSP + VCS + GitHub).
2. **Build IaC** — `INFRA → Apply` (crée EKS/ECR ou GKE/GAR, K8s misconfiguré, etc.).
3. **Build Image via pipeline** — `Trigger Pipeline` (ce guide).
4. **Deploy** — `Deploy pipeline image` (déploie `@sha256:<digest>`).
5. **Attaque** — étapes 1→6, puis pivot code→cloud→SOC.

---

## 5. Exemple AWS (EKS / ECR)

### Étapes

1. **MODE** = `EKS`.
2. **Phase 2** : `INFRA → Apply` → crée l'ECR `k8s-escape-demo/vuln-app` + le cluster EKS.
3. **Phase 3** : `Build Image via Pipeline → Trigger Pipeline`. Le dashboard :
   - résout l'URI ECR depuis le `terraform output ecr_repository_url` ;
   - dispatche `02-ecr-manual-build-push-image.yml` avec les *inputs* :
     `ecr_repository_uri`, `aws_region`, `aws_access_key_id`, `aws_secret_access_key`,
     `aws_session_token`, `image_tag` (vide → `github.sha`), et
     `cortex_api_url` / `cortex_api_key_id` / `cortex_api_key` (scan Cortex CLI) ;
   - côté CI : build → `cortexcli code scan --source GITHUB_ACTIONS` (repo) → `cortexcli image scan` de l'image exacte → push ;
   - **poll** le run jusqu'à `conclusion: success` ;
   - résout le digest : `aws ecr describe-images --image-ids imageTag=<sha>`.
4. **Phase 4** : `Deploy → Deploy pipeline image` → déploie
   `…dkr.ecr.<region>.amazonaws.com/k8s-escape-demo/vuln-app@sha256:<digest>`.
5. **Phase 5** : attaque + onglet **Code → Cloud → SOC**.

### Diagramme de séquence — AWS

```mermaid
sequenceDiagram
    autonumber
    actor Op as Opérateur
    participant DB as Dashboard (Flask)
    participant GH as GitHub Actions
    participant ECR as Amazon ECR
    participant K8s as EKS Cluster
    participant CX as Cortex Cloud

    Op->>DB: Trigger Pipeline (mode EKS)
    DB->>DB: tf output ecr_repository_url
    DB->>GH: POST workflows/02-ecr-manual.../dispatches<br/>(uri, region, AWS keys, Cortex API, tag="")
    Note over GH: workflow_dispatch<br/>(fichier requis sur default branch)
    GH-->>DB: 204 Accepted
    loop poll runs
        DB->>GH: GET runs?event=workflow_dispatch
        GH-->>DB: run id + head_sha
    end
    GH->>GH: docker build (--build-arg GIT_COMMIT…)<br/>tags :<sha> + :latest
    GH->>CX: cortexcli code scan (repo, --source GITHUB_ACTIONS)
    GH->>CX: cortexcli image scan (image exacte, avant push)
    CX-->>GH: Build Image enregistrée (lien repo / pipeline → image)
    GH->>ECR: docker push :<sha> / :latest
    GH-->>DB: conclusion = success
    DB->>ECR: describe-images imageTag=<sha>
    ECR-->>DB: imageDigest sha256:…
    DB->>DB: écrit .pipeline_image.json (status=success)
    Op->>DB: Deploy pipeline image
    DB->>K8s: kubectl apply (image = repo@sha256:…)
    K8s->>ECR: pull by digest
    Note over K8s,CX: agent XDR / agentless remonte<br/>le digest runtime
    Op->>CX: onglet Code→Cloud→SOC (pivot)
    CX-->>Op: registry ↔ runtime ↔ commit (même digest)
```

---

## 6. Exemple GCP (GKE / Artifact Registry)

### Étapes

1. **MODE** = `GCP`.
2. **Phase 2** : `INFRA → Apply` → crée le repo Artifact Registry + le cluster GKE.
3. **Phase 3** : `Trigger Pipeline`. Le dashboard :
   - résout `artifact_registry_url` + `artifact_registry_repository_id` (terraform) ;
   - dispatche `02-gcp-manual-build-push-image.yml` avec les *inputs* :
     `gar_location`, `gcp_project_id`, `gar_repository`, `gcp_sa_key` (SA JSON),
     `image_tag` (vide → `github.sha`), et
     `cortex_api_url` / `cortex_api_key_id` / `cortex_api_key` (scan Cortex CLI) ;
   - côté CI : build → `cortexcli code scan --source GITHUB_ACTIONS` (repo) → `cortexcli image scan` de l'image exacte → push ;
   - **poll** le run jusqu'à `success` ;
   - résout le digest :
     `gcloud artifacts docker images describe <AR_URL>/vuln-app:<sha> --format='value(image_summary.digest)'`.
4. **Phase 4** : `Deploy pipeline image` → déploie
   `<loc>-docker.pkg.dev/<project>/<repo>/vuln-app@sha256:<digest>`.
5. **Phase 5** : attaque + pivot.

### Diagramme de séquence — GCP

```mermaid
sequenceDiagram
    autonumber
    actor Op as Opérateur
    participant DB as Dashboard (Flask)
    participant GH as GitHub Actions
    participant GAR as Artifact Registry
    participant K8s as GKE Cluster
    participant CX as Cortex Cloud

    Op->>DB: Trigger Pipeline (mode GCP)
    DB->>DB: tf output artifact_registry_url / repository_id
    DB->>GH: POST workflows/02-gcp-manual.../dispatches<br/>(location, project, repo, SA JSON, Cortex API, tag="")
    Note over GH: workflow_dispatch<br/>(fichier requis sur default branch)
    GH-->>DB: 204 Accepted
    loop poll runs
        DB->>GH: GET runs?event=workflow_dispatch
        GH-->>DB: run id + head_sha
    end
    GH->>GH: gcloud auth + docker build<br/>(--build-arg GIT_COMMIT…) tags :<sha> + :latest
    GH->>CX: cortexcli code scan (repo, --source GITHUB_ACTIONS)
    GH->>CX: cortexcli image scan (image exacte, avant push)
    CX-->>GH: Build Image enregistrée (lien repo / pipeline → image)
    GH->>GAR: docker push :<sha> / :latest
    GH-->>DB: conclusion = success
    DB->>GAR: gcloud artifacts docker images describe :<sha>
    GAR-->>DB: digest sha256:…
    DB->>DB: écrit .pipeline_image.json (status=success)
    Op->>DB: Deploy pipeline image
    DB->>K8s: kubectl apply (image = repo@sha256:…)
    K8s->>GAR: pull by digest
    Note over K8s,CX: agent XDR / agentless remonte<br/>le digest runtime
    Op->>CX: onglet Code→Cloud→SOC (pivot)
    CX-->>Op: registry ↔ runtime ↔ commit (même digest)
```

---

## 7. Référence API / fichiers

| Élément | Emplacement |
|---|---|
| Déclenchement + poll + résolution digest | `POST /api/pipeline/dispatch` (`dashboard/app.py`) |
| État de la dernière image pipeline | `GET /api/pipeline/status` → `dashboard/.pipeline_image.json` |
| Déploiement par digest | `POST /api/k8s/deploy` `{ "image": "repo@sha256:…" }` |
| Config GitHub | `GET/POST /api/credentials/github`, `POST /api/credentials/github/test` |
| Onboarding VCS | `POST /api/onboarding/vcs`, `GET /api/onboarding/vcs/status` |
| Workflow ECR — « Build & Scan Image → ECR (Dashboard) » | `.github/workflows/02-ecr-manual-build-push-image.yml` |
| Workflow GAR — « Build & Scan Image → GAR (Dashboard) » | `.github/workflows/02-gcp-manual-build-push-image.yml` |
| Pivot code→cloud | `GET /api/code-to-cloud-pivot` (utilise le commit+digest du build pipeline) |

Format de `.pipeline_image.json` :

```json
{
  "image":  "…/vuln-app@sha256:<digest>",
  "digest": "<hex sha256>",
  "tag":    "<commit-sha>",
  "run_id": "<github run id>",
  "run_url":"https://github.com/<owner>/<repo>/actions/runs/<id>",
  "status": "idle | dispatching | running | success | error"
}
```

---

## 8. Dépannage

| Symptôme | Cause probable | Correctif |
|---|---|---|
| `dispatch HTTP 404` | workflow absent de la **default branch** / token sans accès | merge le workflow sur la default branch ; vérifie le scope du token |
| `dispatch HTTP 403/401` | token invalide ou permissions manquantes | *Actions: read/write*, *Contents: read* sur le bon repo |
| Build échoue côté CI | identifiants cloud invalides en *inputs* | re-saisir des clés valides ; clés `ASIA…` : session token obligatoire (pré-check dashboard) |
| `ExpiredToken` / `invalid security token` | credentials AWS temporaires expirés ou incomplets | rafraîchir les credentials dans la carte *AWS Credentials* |
| Étape *Install Cortex CLI* en échec | URL / clé API Cortex invalides, ou runner sans accès au tenant | vérifier *Settings → Cortex* ; le push continue, mais sans lien pipeline → image |
| `failed to execute scanner: CWP, exit status 127` | bibliothèque `libhyperscan` absente du runner (requise par le scanner CWP) | installée par l'étape *Install Cortex CLI* ; l'étape *Diagnose Cortex scan failure* liste les autres bibliothèques manquantes éventuelles |
| Pas de lignée Code-to-Cloud après le run | scan sauté (API Cortex non configurée) ou job de traçage pas encore passé | configurer l'API Cortex et relancer ; sinon attendre le cycle de traçage périodique |
| `could not resolve image digest` | run OK mais tag introuvable au registry | vérifier droits de push, et que l'URI/dépôt résolu correspond |
| Impossible de résoudre l'URI registry | infra non appliquée | `INFRA → Apply` d'abord |
| Rien ne bouge après *Trigger* | token/repo non configurés | *GitHub Pipeline → Configure* |
