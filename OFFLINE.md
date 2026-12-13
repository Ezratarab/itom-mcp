# Offline (air-gapped / on-prem) install: super simple steps

This guide is for when your OpenShift **has no internet**.

**The idea in one sentence:** you collect everything on a computer that HAS internet, carry it
into the offline network (USB stick, file transfer, whatever your company uses), and build there.

You need only **2 things** from the internet:

| # | What | Where it comes from |
|---|------|---------------------|
| 1 | This repository (it already contains all Python packages in `wheelhouse/`) | GitHub |
| 2 | The base image `ubi9/python-312` (the "empty box" the app is built on) | Red Hat registry |

Commands below are for **PowerShell** on Windows. Copy them one at a time.

---

## Part A: on the computer WITH internet

### Step 1. Get the repository

Either click **Code → Download ZIP** on GitHub, or run:

```powershell
git clone -c core.longpaths=true https://github.com/Ezratarab/itom-mcp C:\itom-mcp
```

Tip: keep it in a short folder like `C:\itom-mcp` (also when you unzip). Some wheel file names are long,
and Windows can fail with `Filename too long` inside deep folders.

Look inside the `wheelhouse` folder: you should see about **35 files ending in `.whl`**.
Those are all the Python packages. Nothing else from PyPI is needed.

### Step 2. Get the base image (needs Docker Desktop or Podman)

**Skip this step** if you already know your offline cluster has it (see Step 4, option 1).
If you are not sure, do it anyway. It costs nothing.

```powershell
docker pull registry.access.redhat.com/ubi9/python-312:latest
```
```powershell
docker save -o ubi9-python-312.tar registry.access.redhat.com/ubi9/python-312:latest
```

You now have a file `ubi9-python-312.tar` (about 1 GB).

### Step 3. Carry it over

Copy these to the offline network:

- the `itom-mcp` folder (or the ZIP)
- `ubi9-python-312.tar`

Done with the internet computer.

---

## Part B: on the computer INSIDE the offline network

It needs the `oc` command. Open PowerShell **inside the `itom-mcp` folder**.

### Step 4. Log in and pick your project

```powershell
oc login --server=https://api.<cluster>:6443
```
```powershell
oc projects
```

Pick your project from the list (you cannot create one yourself; ask the admin if the list is empty):

```powershell
oc project <your-namespace>
```

Write down `<your-namespace>`. You need it again in Steps 5 and 8.

### Step 5. Make the base image available to the cluster

Choose the **first option that works** for you.

**Option 1: the cluster already has it (easiest, no tar file needed).** Run:

```powershell
oc get istag python:3.12-ubi9 -n openshift
```

If it prints a line (not "NotFound"), you are done with this step. The value already written
in `openshift/buildconfig.yaml` is correct:
`image-registry.openshift-image-registry.svc:5000/openshift/python:3.12-ubi9`

**Option 2: your company has its own registry** (Nexus, Artifactory, Harbor, Quay...).
Ask your team for its address, for example `nexus.mycompany.local:5000`. Then:

```powershell
docker load -i ubi9-python-312.tar
```
```powershell
docker tag registry.access.redhat.com/ubi9/python-312:latest nexus.mycompany.local:5000/ubi9/python-312:latest
```
```powershell
docker login nexus.mycompany.local:5000
```
```powershell
docker push nexus.mycompany.local:5000/ubi9/python-312:latest
```

The value for Step 6 is `nexus.mycompany.local:5000/ubi9/python-312:latest`.

**Option 3: push it into OpenShift's own registry.** Find its outside address:

```powershell
oc registry info --public
```

If this prints nothing, the admin has not exposed it: ask them, or use option 2. If it prints an address
(for example `default-route-openshift-image-registry.apps.mycluster.local`):

```powershell
docker load -i ubi9-python-312.tar
```
```powershell
oc registry login --registry=default-route-openshift-image-registry.apps.mycluster.local
```
```powershell
docker tag registry.access.redhat.com/ubi9/python-312:latest default-route-openshift-image-registry.apps.mycluster.local/<your-namespace>/python-312:latest
```
```powershell
docker push default-route-openshift-image-registry.apps.mycluster.local/<your-namespace>/python-312:latest
```

The value for Step 6 is `image-registry.openshift-image-registry.svc:5000/<your-namespace>/python-312:latest`.

### Step 6. Tell the build where the base image is

Open `openshift/buildconfig.yaml` and find this line:

```yaml
          value: "image-registry.openshift-image-registry.svc:5000/openshift/python:3.12-ubi9"
```

- Option 1: leave it as it is.
- Option 2 or 3: replace the text between the quotes with your value from Step 5.

Leave `OFFLINE` set to `"1"`. That tells the build to use `wheelhouse/` and never go to the internet.

### Step 7. Build the image

```powershell
oc apply -f openshift/buildconfig.yaml
```
```powershell
oc start-build itom-mcp --from-dir=. --follow
```

Wait. At the end you should see `Push successful`. You will see lines like
`Processing /tmp/wheelhouse/...`. That is the offline packages being used.

### Step 8. Point the Deployment at your image

Open `openshift/deployment.yaml` and find:

```yaml
          image: image-registry.openshift-image-registry.svc:5000/itom-mcp/itom-mcp:latest
```

Change the middle `itom-mcp` to **your namespace**:

```yaml
          image: image-registry.openshift-image-registry.svc:5000/<your-namespace>/itom-mcp:latest
```

### Step 9. Make the password secret

First make the client tokens (copy the whole line):

```powershell
function New-McpToken { $b = New-Object byte[] 32; [Security.Cryptography.RandomNumberGenerator]::Create().GetBytes($b); -join ($b | ForEach-Object { '{0:x2}' -f $_ }) }
```
```powershell
"claude-desktop:$(New-McpToken)`ndify:$(New-McpToken)" | Set-Content -NoNewline -Encoding ascii tokens.txt
```

Then the secret (put your real ServiceNow user and password):

```powershell
oc create secret generic itom-mcp-secrets --from-literal=servicenow-username=<sn-user> --from-literal=servicenow-password='<sn-password>' --from-file=mcp-auth-tokens=tokens.txt
```

Show the tokens once, save them somewhere safe (your clients need them), then delete the file:

```powershell
Get-Content tokens.txt; Remove-Item tokens.txt
```

### Step 10. Fill in your settings

Open `openshift/configmap.yaml` and change these lines:

| Line | Put |
|------|-----|
| `SERVICENOW_INSTANCE_URL` | your ServiceNow address, e.g. `https://servicenow.mycompany.local` |
| `SERVICENOW_ALLOWED_HOSTS` | **on-prem ServiceNow almost always needs this.** Remove the `#` and put your ServiceNow domain, e.g. `mycompany.local` |
| `SERVICENOW_AUTH_TYPE` | `basic` (user + password), unless you use OAuth |
| `FORWARDED_ALLOW_IPS` | the output of: `oc get network.config cluster -o jsonpath='{.spec.clusterNetwork[*].cidr}'` |
| `MCP_ALLOWED_HOSTS` | `itom-mcp.apps.<cluster-domain>,itom-mcp,itom-mcp:8080` |

Find `<cluster-domain>` with:

```powershell
oc get ingresses.config cluster -o jsonpath='{.spec.domain}'
```

Open `openshift/service-route.yaml` and set `host:` to the same `itom-mcp.apps.<cluster-domain>`.

**ServiceNow uses a company certificate?** (common on-prem: errors like `CERTIFICATE_VERIFY_FAILED`
in the logs). Get your company CA file (`.pem`) from your team, then:

```powershell
oc create configmap itom-mcp-ca --from-file=ca.pem=<path-to-company-ca.pem>
```

and in `openshift/deployment.yaml` add under `env:`

```yaml
            - name: CA_BUNDLE
              value: /etc/pki/company/ca.pem
```

under `volumeMounts:`

```yaml
            - name: company-ca
              mountPath: /etc/pki/company
              readOnly: true
```

and under `volumes:`

```yaml
        - name: company-ca
          configMap:
            name: itom-mcp-ca
```

### Step 11. Deploy

```powershell
oc apply -k openshift/
```
```powershell
oc rollout status deployment/itom-mcp
```

> If `oc apply -k` says you are not allowed to create `networkpolicies` or `poddisruptionbudgets`,
> open `openshift/kustomization.yaml`, delete the line `- networkpolicy.yaml`, run it again,
> and ask your admin to apply `openshift/networkpolicy.yaml` for you.

### Step 12. Check it works

```powershell
oc get pods
```

Both pods should say `Running` and `1/1`.

```powershell
curl.exe https://itom-mcp.apps.<cluster-domain>/healthz
```

You should get `{"status":"ok"}`. Then connect your MCP client to
`https://itom-mcp.apps.<cluster-domain>/mcp` with the header `Authorization: Bearer <its token>`.

---

## Something went wrong?

| You see | It means | Do this |
|---------|----------|---------|
| `you may not request a project via this API` | you cannot create projects | use one from `oc projects` (Step 4) |
| build fails at `FROM` / `manifest unknown` / `unauthorized` pulling the base image | the cluster cannot reach the base image | redo Steps 5 and 6 |
| `No matching distribution found` or `Could not find a version` | `wheelhouse/` is missing or old | make sure the `wheelhouse` folder came over with all `.whl` files |
| `THESE PACKAGES DO NOT MATCH THE HASHES` | a wheel file got damaged in transfer | copy the `wheelhouse` folder again |
| pod `ImagePullBackOff` | wrong `image:` in deployment.yaml | redo Step 8 |
| pod `CrashLoopBackOff` | bad setting | `oc logs deployment/itom-mcp` and read the last lines |
| `CERTIFICATE_VERIFY_FAILED` in logs | company certificate | the CA part of Step 10 |
| `is not in SERVICENOW_ALLOWED_HOSTS` in logs | ServiceNow domain not allowlisted | set `SERVICENOW_ALLOWED_HOSTS` (Step 10) |
| `421` / `Invalid Host header` | Route host and `MCP_ALLOWED_HOSTS` differ | make them the same (Step 10) |

## For maintainers: refreshing wheelhouse/

When `requirements.lock` changes, refill `wheelhouse/` on a machine with internet, then commit it:

```powershell
Remove-Item wheelhouse\*.whl; python scripts/download_wheels.py
```

(`bash scripts/download_wheels.sh` does the same on Linux/macOS.) Every wheel is still checked
against the hashes in `requirements.lock` during the build, so a wrong file cannot slip in.
