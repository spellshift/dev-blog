---
layout: post
title: AutoTagging - Operating with 1,000 beacons.
subtitle: Never send an LLM to do a math job.
gh-repo: spellshift/realm
gh-badge: [star, fork, follow]
tags: [tavern, infra]
comments: true
mathjax: true
author: Hulto
---

## Realm scales but humans don't

Operating with over 1,000 beacons is a good problem to have, but still a problem.
How do you task that many beacons in a coherent way? "All linux" is rarely the scope you want to task at.
How do you review output for that many beacons? I'm terminally online, but even I don't want to scroll that much.

The approach I've found that works best is logical groupings of similar systems. This lets you task one beacon per grouping, all beacons within the same grouping, or review output by grouping.

You might be asking how you even build those groupings at scale.
Rarely will you have 1,000 unique systems. There may be workstations, servers in the same cluster, and pods running the same container. We could manually create these groupings, but at this scale it's hard to keep up.

To solve this problem we turned to "AI". We could have an LLM review every host, beacon, and task, but that would be slow and expensive and would require re-benchmarking efficacy on every model update. LLMs are neat, but they don't solve every problem. Instead, we turned to more traditional ML solutions like [eyeballer](https://github.com/BishopFox/eyeballer) from BishopFox or my [buckets](https://github.com/hulto/buckets) project, where groupings are created from a structured feature set—whether that's a CNN analyzing an image or vectorizing discrete host attributes.

## Feature Engineering

In Realm, auto-tagging (`runHostAutogroup` in Tavern) groups hosts into service role tags using data from each host's **earliest-created** `"Process list"` task (`CreatedAt`), which keeps the snapshot close to initial state and reduces post-exploitation drift.

From each host snapshot, we extract five feature blocks (with external IP features disabled by default):

1. **Process paths (`procpath`):** Each running process is reduced to an atomic token—its full lowercased executable path (falling back to the bare process name only when the path is empty), deliberately omitting command-line arguments, environment variables, working directory, and raw process count. Before counting, we strip common OS baseline noise using an embedded per-platform list of processes seen on `>=90%` of hosts in historical engagements (`baseline_processes.json`), plus a pattern filter for pathless Linux kernel threads (`kworker`, `ksoftirqd`, `irq`, etc.).
2. **Beacon principal (`principal`):** The identity the beacon authenticated as (`Beacon.Principal`).
3. **Hostname (`hostname`):** Alphanumeric tokens (`[a-zA-Z0-9]+`) extracted from the hostname, after dropping generic placeholders like `localhost`, `ubuntu`, or `windows`.
4. **Primary IP octets (`ipoctet`):** Only the **3rd and 4th octets** of the host's `PrimaryIP` as categorical tokens (`oct3_*`, `oct4_*`), ignoring loopback/unset addresses (`127.0.0.1`, `0.0.0.0`) and deliberately excluding the raw full IP. Infrastructure teams often encode role or subnet conventions into these octets (e.g., DNS on `.53`), so even without knowing the naming scheme ahead of time we can capture structural similarity.
5. **Platform (`platform`):** The host's OS platform (`Host.Platform`).

Rather than flattening everything into a single unweighted one-hot array, Realm vectorizes each block independently and concatenates them:

- `procpath`, `principal`, and `hostname` use a **TF-IDF vectorizer** (`MinDF: 2`, vocabulary capped at `400`, `100`, and `100` features respectively, smooth IDF `ln((1+n)/(1+df)) + 1`) with **per-block L2 normalization**.
- `ipoctet` uses an unweighted **binary presence (`0`/`1`) vectorizer** (`MinDF: 2`).
- `platform` uses a **one-hot vectorizer**.

Per-block L2 normalization is important mechanically: it keeps a host with 100 processes from dominating Euclidean distances over IP octets, hostname tokens, principal, and platform.

## KMeans Clustering

Once hosts are vectorized, Realm runs a pure-Go **KMeans** implementation using **Euclidean distance**—chosen over cosine/L2-normalized full-vector variants and HDBSCAN because it consistently performed better on our benchmark data.

Mechanically, clustering works as follows:

- **Greedy k-means++ initialization:** Rather than random centroids or single-draw k-means++, each centroid step samples `2 + int(ln(k))` candidate points weighted by squared distance (`D²`) and keeps whichever candidate lowers total potential the most (matching scikit-learn's `init="k-means++"`).
- **Multiple restarts & Lloyd's algorithm:** For a given `k`, KMeans runs `10` random restarts (`NInit = 10`) of up to `100` Lloyd iterations (`MaxIter = 100`), stopping early on convergence, re-seeding any empty cluster to a random host to avoid `NaN`s, and keeping the lowest-inertia result. Runs are seeded with `time.Now().UnixNano()` so operators can re-run if a clustering lands in a poor local optimum.
- **Pinned `k` vs. auto-`k`:** Users can specify `k` directly (`0 < k < hostCount`) when they know roughly how many roles exist in an environment. Otherwise, `ChooseKAuto` grid-searches **`k = 4` to `40` in steps of `2`** (`KMin = 4`, `KMax = 40`, `KStep = 2`, clamped below the host count) and picks the `k` with the highest mean **Silhouette Score** (scoring singleton clusters as `0`). Note that because `KStep = 2`, auto-selection only evaluates even values of `k` and requires at least `4` hosts with `"Process list"` data.

Each resulting cluster is saved as a `KindService` tag with a generated placeholder name (`namegen.NewSimple()`), ready for an operator to review and rename once instead of tagging hundreds of hosts individually. (In the Tavern UI, this pairs with `groupHostsBySubnet` for deterministic subnet-based `KindGroup` tags.)

## Evaluation

To evaluate our solution we took hand-labeled data from past red vs. blue events (`ists`, `rmccdc`, and `seccdc`) and checked the efficacy of our clustering against known-good labels. Because unsupervised clusters don't carry semantic names, accuracy is measured via `ClusteringAccuracy`—using the Hungarian algorithm to find the optimal 1-to-1 assignment between predicted clusters and ground-truth labels on the confusion matrix (i.e., if an operator picks the single best name for each cluster, what fraction of hosts are grouped correctly).

![Auto tagging efficacy](/assets/img/autotagefficacy.png)

With an oracle `k`, KMeans hits **99.6%–100%** grouping accuracy across all three datasets; fully unsupervised auto-`k` achieves **92.7%–98.3%**, where the small gap largely comes from the even-step grid over-splitting slightly (e.g., auto-picking `18` vs. `15` true groups on `ists`, or `24` vs. `23` on `seccdc`). To ensure our golang implementation was efficient, we benchmarked each run against a similar implementation in Python using the [scikit-learn](https://scikit-learn.org/) library.

## Best Practices

- **Collect `"Process list"` data early:** Auto-clustering pulls each host's earliest-created `"Process list"` task and requires at least `4` hosts with process-list data for auto-`k` (or `k + 1` hosts when `k` is specified). Running `"Process list"` across hosts shortly after initial callback gives the cleanest role signal.
- **Specify `k` when you know your target count:** Passing an explicit `k` is the single biggest accuracy lever (closing the gap toward `oracle-k`) and lets you choose odd counts or fewer than `4` groups outside the `4..40` even-step grid search.
- **Pair service clustering with subnet grouping and review tags:** Use subnet auto-tagging (`groupHostsBySubnet`) for network boundaries and process clustering (`runHostAutogroup`) for host roles. Since each clustering run creates fresh `KindService` tags with generated names and leaves existing tags intact, review and rename the resulting clusters—or remove them and re-run if you want a new random restart.

