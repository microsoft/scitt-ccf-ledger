# Reproducibility

The ledger application is running in a trusted execution environment and has a measurement associated with it which does not change. The goal is to reproduce the same measured value from the source code to ensure the code can be trusted, transparent and auditable.

## Prerequisites

The rebuild requires Linux on `x86_64`, Git, Python 3, GNU tar, `jq`, Docker
with BuildKit 0.11 or newer, and enough disk space for two uncached image
builds. The reproducibility checks in this guide compare the ordered,
uncompressed filesystem layers used to derive dmverity measurements. Registry
manifests, compression, signatures, attestations and pipeline-added image labels
are outside that comparison.

Releases carry two assets that record what was built and verified:
`reproduce.json`, listing the build inputs and the Docker and BuildKit versions
used, and `image-layers.txt`, listing the verified filesystem layer digests.
The `context_sha256` field in `reproduce.json` is the digest of the build
context, so you can confirm you are building from the same input before
comparing layers. `scripts/reproduce-image.sh context` normalizes the archive
headers that tar fills in at its own discretion, so this digest depends on the
files being archived rather than on the version of tar you happen to have.
Start from those when reproducing a published release, and
reproduce with the recorded tool versions if an exact match is required.
The `image_id` field records what the building Docker called the result and is
informational: a containerd backed image store reports a different digest for
the same image than the classic store does. Compare the layers.

You also need a couple pieces of information to begin with:

- The ledger certificate. It might be distributed in a variety of ways by the ledger operator, please follow their guidance. Otherwise it is accessible at `https://<LEDGER-URL>/node/network`, e.g.:

    ```sh
    $ curl -k "https://<LEDGER-URL>/node/network" | jq -r .service_certificate > cacert.pem
    ```

- The quote of a running application code, get it from `https://<LEDGER-URL>/node/quotes` which will contain the measurements of each node in the network. They will be the same almost all of the time except when upgrading to the new version e.g.:

    ```sh
    $ curl -s --cacert cacert.pem https://<LEDGER-URL>/node/quotes > node-quotes.json
    ```

- Image version, usually found in `https://<LEDGER-URL>/app/version`.

    ```sh
    $ curl -s --cacert cacert.pem https://<LEDGER-URL>/app/version | jq ".version"
    "0.18.2_1.0.034842-3730a2c7"
    ```
  
  Treat this value as the image version, not necessarily as an unambiguous source revision. Official image labels may identify the operator repository rather than the SCITT source repository. In this example the tag `0.18.2` points to this repository.

- Security policy used to verify the container image ([ccf docs](https://microsoft.github.io/CCF/main/governance/gov_api_schemas/2024-07-01.html#get--gov-service-join-policy)), it will contain image layers, e.g.:

    ```sh
    $ curl -s --cacert cacert.pem https://<LEDGER-URL>/gov/service/join-policy?api-version=2024-07-01 > service-join-policy.json
    ```

### Extract measurements from the report

The quote contains the attestation report that has the necessary measurements. `Measurement` will have the launch measurement of the guest virtual machine (aka utility VM or UVM) which was used to run the container. `Host data` will have the security policy measurement which was used to make sure no other container was launched except the one you are inspecting. More detail on implementing relying party logic can be [found in Confidential ACI scheme documentation](https://github.com/microsoft/confidential-aci-examples/blob/main/docs/Confidential_ACI_SCHEME.md#reference-info-base64).

- Decode the report and save it to a file:

    ```sh
    $ cat node-quotes.json | jq -r '.quotes[0].raw' | base64 -d > snp-report.bin
    ```

- Inspect the report to get the measurements. You could use https://github.com/virtee/snpguest to display the report details, e.g.:

    ```sh
    $ curl -LO https://github.com/virtee/snpguest/archive/refs/tags/v0.8.0.tar.gz
    $ tar -xvf v0.8.0.tar.gz
    $ cd snpguest-0.8.0
    $ cargo build -r
    $ cd ..
    $ ./snpguest-0.8.0/target/release/snpguest display report snp-report.bin
    <...>
    Measurement:
    18 25 a4 bf 2a 9c 38 35 66 a7 17 63 26 83 9a c0
    e3 6a 1c 5b 37 e9 e6 fa bc 8f dd 71 30 d5 8c ef
    56 f4 34 75 02 b9 47 89 53 0c ec 19 8a a5 15 43

    Host Data:
    5a e7 b1 4e e0 c9 c4 fe 26 7d 19 1f 25 b2 0f ff
    e2 4e 29 c4 ac 41 9c 50 50 1d 20 c8 69 bb ba 65
    <...>
    ```
  
  - You will need host data digest to extract the correct join policy from the `service-join-policy.json` file.


- You could also verify the provided report with services such as Microsoft Azure Attestation Service, this step is excluded for brevity reasons

### Extract image layers from security policy

Inspect the service join policy content and extract the Rego policy used to validate the container, there might be multiple join policies but they are keyed by their digest which is in the host data measurement above:

```sh
$ cat service-join-policy.json | jq -r '.snp.hostData["5ae7b14ee0c9c4fe267d191f25b20fffe24e29c4ac419c50501d20c869bbba65"]' | printf "%s" "$(cat)" > ccepolicy.rego
```

_`printf "%s" "$(cat)"` is important to not to create additional line in the file as otherwise sha256 digests will not match._

The policy is used by the Utility VM (UVM) to launch a container group (this ledger application). It contains the image layers we want to compare and be able to reproduce.

You can use an OPA agent to convert the Rego file to JSON to then select layers or do that manually, e.g.:

```sh
$ curl -s -LO https://openpolicyagent.org/downloads/v1.1.0/opa_linux_amd64_static
$ chmod 755 opa_linux_amd64_static
$ ./opa_linux_amd64_static parse ccepolicy.rego -f json > ccepolicy.json

# Preserve container names while extracting their layers.
$ jq '[ .rules[] |
    select(.head.name == "containers") |
    .head.value.value[] |
    (.value | map({key: .[0].value, value: .[1]}) | from_entries) |
    {name: .name.value, layers: [.layers.value[].value]}
  ]' ccepolicy.json > containerlayers.json
```

`containerlayers.json` should contain the names and layers of all containers, including the SCITT application, `pause` container and other operator containers, e.g. used for collecting logs. Inspect it, identify the application container name for the deployment, and select it rather than assuming it is the first entry:

```sh
$ jq . containerlayers.json
$ jq -r '.[] | select(.name == "<APPLICATION-CONTAINER-NAME>") | .layers[]' containerlayers.json > expected-layers.txt
```

The `name` field is policy-generator and deployment dependent. Older policies may omit it or use a different identifier. If it is absent, inspect the policy and select the application entry using the available identity fields or its position; verify that `expected-layers.txt` is not empty before continuing.

**Note:** image layers in the security policy use [dmverity hashes](https://www.kernel.org/doc/html/latest/admin-guide/device-mapper/verity.html), hence you will need to convert the built container image before comparison, see [`microsoft/integrity-vhd` CLI](https://github.com/microsoft/integrity-vhd/tree/main/cmd/dmverity-vhd).

**Note:** In the example here the policy was created with the `az confcom acipolicygen` CLI for the confidential Azure container instances (C-ACI). But the policy could also be for confidential AKS (C-AKS) and the location of the containers and layers would be slightly different.

## Reproduce measurements

### 1. Verify security policy is the same

`Host data` contains the sha-256 digest of the security policy (e.g. `5ae7b14ee0c9c4fe267d191f25b20fffe24e29c4ac419c50501d20c869bbba65`). The policy can be obtained like it was shown above and saved to a file `ccepolicy.rego`. The hash of the Rego policy is the same as the one in the report:

```sh
$ sha256sum ccepolicy.rego

5ae7b14ee0c9c4fe267d191f25b20fffe24e29c4ac419c50501d20c869bbba65  ccepolicy.rego
```

Now it is clear that the contents of the policy (image layers) can be trusted in the next step. This is because the policy was evaluated in the UVM and it's measurement was included in the report. The report could only be generated and signed in a valid TEE.

### 2. Build container and compare layers

Download and build dmverity-vhd tool to convert the built image to dmverity hashes. Use a recent `dmverity-vhd` version that supports the OCI image layout emitted by current Docker versions:


```sh
$ git clone --depth 1 https://github.com/microsoft/integrity-vhd.git
$ git -C integrity-vhd checkout a63cb455d8cab7a3441d1c0cb10dac4d658e20ce
$ git -C integrity-vhd rev-parse HEAD
$ go build -C integrity-vhd -o ../dmverity-vhd ./cmd/dmverity-vhd
```

#### Rebuild the image from source

To rebuild, check out the resolved SCITT version using the application version tag:

```sh
$ git clone https://github.com/microsoft/scitt-ccf-ledger.git source
$ git -C source checkout --detach <TAG or COMMIT>
```

Manual builds and the GitHub Actions gate go through
`scripts/reproduce-image.sh`. The OneBranch pipeline uses the same normalized
context and build arguments with its governed `imagebuildinfo` task, because
OneBranch does not permit custom Docker commands in that job:

```sh
$ cd source
$ export IMAGE="scitt-reproduction:<APP-VERSION>"
$ ./scripts/reproduce-image.sh all "${IMAGE}" ../reproduction
```

This archives the selected source commit (not the mutable working tree or git
index), normalizes path order, ownership, modes and mtimes derived from
`SOURCE_DATE_EPOCH`, builds the image with the canonical arguments, and writes
`../reproduction/reproduce.json`. The output directory must be new so deleted
source files cannot survive from an earlier build.

**When checking against the published image**

When reproducing a *published* image, do not let the version and timestamp be
re-derived from git, because new tags and commits change them. Take them from the
image itself and pass them explicitly:

```sh
$ docker run --rm --entrypoint cat <ORIGINAL-IMAGE> /opt/scitt/share/VERSION
$ export SCITT_VERSION_OVERRIDE="<value printed above>"
$ export SOURCE_DATE_EPOCH="$(git -C source show -s --format=%ct <COMMIT>)"
$ export SOURCE_COMMIT="$(git -C source rev-parse <COMMIT>)"
$ export IMAGE="scitt-reproduction:${SCITT_VERSION_OVERRIDE}"
$ (cd source && ./scripts/reproduce-image.sh all "${IMAGE}" ../reproduction)
```

**Compute and compare the rebuilt hashes**

```sh
$ ./dmverity-vhd --docker roothash -i "${IMAGE}" > rebuilt-roothash.json
$ jq -r '.layers[]' rebuilt-roothash.json > rebuilt-layers.txt
$ diff -u expected-layers.txt rebuilt-layers.txt
```

**Check the rebuild against the layers the release published**

The step above compares your rebuild with the image you extracted layers from.
This instead compares it with the record published at release time, which does
not depend on having the original image to hand:

```sh
$ jq -r '.layers[]' ../reproduction/reproduce.json > rebuilt-diff-ids.txt
$ ./scripts/compare-published-layers.sh rebuilt-diff-ids.txt <RELEASE-TAG>
```

**Check a rebuild against the layers GitHub Actions built for any commit**

Releases carry a published record, but most commits do not. For those, the
reproducibility workflow records the verified layer digest as a commit status
on the commit it built, which is readable without credentials:

```sh
$ ./scripts/compare-github-layers.sh rebuilt-diff-ids.txt <BUILT-COMMIT> [CONTEXT-SHA256]
```

Pass the commit that was built, which for a pull request is the
`refs/pull/N/merge` commit named by `source_commit` in `reproduce.json` rather
than the branch head. GitHub rebuilds that merge commit whenever the head or
the target branch moves, so comparing anything else would compare two builds of
different sources.

The merge ref can also be regenerated with identical parents and source tree
but a different timestamp and commit hash. Since the hash and timestamp are
build inputs, those commits do not produce interchangeable images. For PRs,
after recording the verified layers, GitHub also records the built merge SHA
on the PR head under `reproducibility/merge/<BASE-COMMIT>`. Before creating its
build context, OneBranch waits for that record and selects the immutable commit
using `scripts/resolve-github-pr-source.py`. The resolver verifies both parents
and the source tree against its checkout. It fails if the record is missing or
does not match; it never falls back to building the mutable merge ref. Main
and release-tag builds continue to use their checked-out commit directly.
While waiting it polls with conditional requests, which GitHub does not count
against its API rate limit. If GitHub still rate-limits it, it waits for the
limit to reset within its timeout (`SCITT_STATUS_TIMEOUT`, default 20 minutes),
and fails if the reset comes later. Setting `GITHUB_TOKEN` authenticates its
requests, raising the limit.

It reads the record over the network, so it needs to reach
`https://api.github.com`. If it cannot, it fails rather than passing: a check
that read nothing has not shown the two builds to agree. It exits 0 on a match,
1 when the records differ or could not be read, and 2 when GitHub has published
no record for that commit.

That last case is separated because the right response depends on the caller. A
third party checking an arbitrary commit may simply not have one to compare
with. The OneBranch pipeline runs this against every commit it builds, where
GitHub builds the same commit, so it treats a missing record as a failure — the
comparison did not happen, which is not the same as there being nothing to
compare. That is what keeps the two build systems from drifting apart between
releases.

**Troubleshooting**

Docker labels affect the image configuration and full image digest, but not the filesystem dmverity layer hashes. Include the labels from the build log when reproducing the complete image digest.

Three files inside the image help diagnose a mismatch:

- `/opt/scitt/share/VERSION` - the version the image was built with.
- `/opt/scitt/share/build-inputs.json` - the CCF release the image was built
  from, and the SHA-256 of the CCF `reproduce.json` and the CCF RPM as they
  were downloaded, together with the tdnf snapshot time those selected. Each
  hash is computed by the build stage that downloads the file, so it describes
  the bytes that entered this image rather than whatever those URLs serve when
  the question is asked. `reproduce.json` is written from this file.
- `/opt/scitt/share/packages.txt` - the sorted name, epoch, version, release and
  architecture of every RPM installed at build time. A valid, canonical RPM
  database is retained for the operating-system packages so package inspection,
  later `tdnf` operations and vulnerability scanning continue to work. The
  SCITT entry is recorded in `packages.txt` and removed from the database after
  installation because its development-only static archives are not shipped in
  the runtime image.

The image has no shell, so read them by creating a container without starting
it:

```sh
$ container=$(docker create <IMAGE>)
$ docker cp "${container}:/opt/scitt/share/build-inputs.json" -
$ docker rm "${container}"
```

#### If you have access to the original image

If the original image is accessible, compute its dmverity hashes and compare them with `expected-layers.txt`. This authenticates the deployed image independently of whether a historical rebuild is possible.

```sh
$ docker pull <ORIGINAL-IMAGE>
$ ./dmverity-vhd --docker roothash -i <ORIGINAL-IMAGE> > original-roothash.json
$ jq -r '.layers[]' original-roothash.json > original-layers.txt
$ diff -u expected-layers.txt original-layers.txt
```

#### Historical build limitations

Some historical images cannot be reproduced bit-for-bit from the source revision and Docker command alone as the environment changed over time introducing values that change on each build. To mitigate against these issues, an automated reproducibility check is run on every commit.

The GitHub Actions check builds the same normalized source context twice on
independent runners and requires the ordered filesystem layer digests to match
exactly. Complete image IDs are printed for diagnostics but are not gated,
because image configuration metadata is outside the dmverity layer comparison
scope. The second build deliberately runs in a different environment (different
context path depth, time zone, locale and umask) so that filesystem sensitivity
fails the gate immediately instead of surfacing years later. It also runs for
release tags, and for those it attaches `reproduce.json` and `image-layers.txt`
to the GitHub release. Workflow artifacts expire, so the release assets are the
durable record of what a release was built from and which layers it produced.

Because that check builds twice at the same moment, it detects sensitivity to
the build environment but cannot detect an input that changes or disappears as
time passes: both builds would consume the same changed input and still agree.
The `Historical docker reproducibility` workflow covers that case. It runs
weekly, rebuilds the most recent release tag, and compares the result with the
`reproduce.json` published for that release, reporting which recorded input
changed when the layers no longer match. It can also be started manually
against any tag or commit. A failure there means a published image can no
longer be reproduced, which is the failure mode this guide exists to prevent.

#### What is pinned, and what is only recorded

The base image is pinned by tag **and** digest, so a rebuild always starts from
exactly the same bytes.

Both halves have to move together. Dependabot rewrites the tag and the digest
as a pair, so an ordinary bump needs no manual work. A digest that is missing,
or that no longer matches what the registry serves for the tag, means the two
disagree about which image the build uses, and `scripts/check-build-inputs.sh`
fails naming both values. That happens when the `FROM` line is hand-edited or a
merge takes a tag from one side and a digest from the other. Re-resolve the
digest for the tag that should win, rather than deleting either half:

```sh
curl -sSI --location \
  -H 'Accept: application/vnd.docker.distribution.manifest.list.v2+json' \
  -H 'Accept: application/vnd.oci.image.index.v1+json' \
  https://mcr.microsoft.com/v2/azurelinux/base/core/manifests/<tag> |
  grep -i '^docker-content-digest'
```

The CCF release is pinned by version alone. The tdnf snapshot time, which
selects every Azure Linux package version in the image, is read out of that
release's own `reproduce.json` while the build runs rather than being repeated
in the Dockerfile. Moving to a new CCF release therefore means changing one
value, and the snapshot time cannot fall out of step with the release it
belongs to.

The trade-off is worth being explicit about. Because nothing pins the bytes of
the CCF assets, a rebuild follows whatever that release serves at the time. If
`reproduce.json` or the CCF RPM were ever replaced under a published release,
the rebuild would consume the new content and produce a different image rather
than failing. What protects against that is recording rather than pinning: each
build stage hashes the CCF asset it downloads at the moment it downloads it and
writes the result into the image, where `scripts/reproduce-image.sh` reads it
back out into `reproduce.json` as `ccf_reproduce_sha256`, `ccf_rpm_sha256` and
`tdnf_snapshottime`. The historical rebuild check compares those against the
values recorded when the release was published. So a change of this kind is
**detected and named** after the fact rather than **prevented** at build time.

Hashing inside the build is what makes those fields evidence. A checksum
fetched afterwards would describe what the CCF release serves at that moment,
which is the very thing that may have changed, and could name bytes that the
image was never built from.

`scripts/check-build-inputs.sh` reports the same values on a schedule, so a CCF
asset that moves or disappears shows up within the week rather than years later.
`scripts/check-ccf-version.sh` confirms that all six files naming the release
agree on it; see [DEVELOPMENT.md](../DEVELOPMENT.md).

### 3. Verify UVM

The details of how to reproduce the UVM (to compare it to a `measurement` in the report) are not ready yet.

UVM measurements can be authenticated using [platform endorsements](https://github.com/microsoft/confidential-aci-examples/blob/main/docs/Confidential_ACI_SCHEME.md#reference-info-base64). To get platform endorsements:

```sh
$ curl -s --cacert cacert.pem https://<LEDGER-URL>/node/quotes/self > node-quote.json
$ cat node-quote.json | jq -r '.uvm_endorsements' | base64 -d > uvm_endorsements.cose
... verify cose signing envelope ...
```

UVM endorsement policy can also be seen in `service-join-policy.json`.
