# Can a whole build be a filesystem transaction?

**Research proposal.** The examples below are pseudocode. Branching, live checkout and the transaction API are experiments to try.

Suppose an agent changes an API and all its callers. A second VM runs a test watcher against the same workspace. Can the agent run the compiler and tests on its edits while the watcher continues to see the last working tree? Can the agent then publish the exact tree it tested, provided nobody changed the base?

```python
with workspace.transaction() as tx:
    tx.writeFile("src/api.rs", new_api)
    tx.writeFile("src/client.rs", new_client)
    tx.run(["cargo", "test"], check=True)
    candidate = tx.freeze()
    approval = policy.review(candidate.diff())
    candidate.commit(approval)  # conflict if the workspace moved
```

The agent and its conversation survive an abort. Only changes inside the selected filesystem view are disposable. Network requests, terminal output and writes to other mounts escape that boundary. A test runner needs a separate scratch mount for artifacts it doesn't intend to publish.

## What we have today

- [CoW checkpoints](../src/nanofs/mod.rs) preserve old data pages and log earlier inode contents. [Offline rollback](../src/nanofs/coord/tool.rs) replays undo records into one live inode table, rewinds allocation and drops later checkpoints. [The checkpoint test](../tests/nanofs-ckpt) exercises this path.
- In [shared mode](../src/nanofs/coord/main.rs), the coordinator serializes mutations. VMs walk paths and read mapped pages directly. A writer holding the coordinator mutex cannot keep those readers from seeing half of an in-place update.

The central experiment is whether we can keep those local reads while publishing an entire change at once.

## Start with a pair of files

Have VM A repeatedly write the same revision number to `api` and `client`. Have VM B read both. Force a pause between writes so the ordinary operations demonstrate the failure reliably. Then test the proposed contract.

| Reader | Allowed result during a commit from A to B |
| --- | --- |
| One whole-file read | Complete A or complete B, even for a file spanning many pages |
| Two independent reads | A then B is possible if the commit falls between calls |
| Both reads in one pinned view | A/A or B/B only |
| Watcher following a notification | The announced commit is already published, though a newer one may exist |

Atomic publication alone cannot make separate reads a snapshot. Give readers a way to pin a view, including a read-only mount for an unmodified test suite.

## Smallest useful interface

Start with regular files on a single nanofs mount. Let the EL0 VFS resolve paths, enforce credentials and check policy. Let nanofs stage data and publish versions. In shared mode the coordinator owns the commit decision across VMs and host writers.

```python
contents, version = workspace.readFile("config.json")
updated = edit(contents)  # another VM may save the file meanwhile
workspace.writeFile("config.json", updated, ifVersion=version)
```

Read one version through the last byte. Stage the entire replacement before making it visible. A stale token must fail even after unlink and recreation at the same path. Start with a branch-wide generation for simplicity. Measure false conflicts from unrelated writes before considering per-file tokens and directory versions.

Specify replacement semantics explicitly. Replacing a directory entry leaves old descriptors and other hard links on the old inode. Updating the inode affects all its names. Test both against language runtime expectations before treating a whole-file call as a transparent optimization. Decide which metadata survives and how to handle symlinks. Check policy on the resolved target and bind the decision to the exact staged bytes.

## From checkpoints to simultaneous views

```text
base ── dependencies ── task ── fix A ── tests pass
                          └──── fix B ── tests fail
```

1. **Offline branches.** Give each checkpoint a stable ID and parent. To move from fix B to fix A, undo to task and redo to fix A. Preserve the departing inode states and reserve pages reachable from either branch. Exercise repeated switches, deletion and recreation, pruning, compaction and layer export from an ancestor.
2. **Live checkout.** Switch only the workspace mount. Keep open descriptors, working directories and mappings attached to valid objects. Reject a switch when that guarantee cannot be met. Check watches and stale host handles across switches.
3. **Concurrent mounts.** Try a materialized inode table per active branch with shared CoW data pages. Compare with copying only changed metadata pages. Multiple mounts can follow the same branch, diverge or pin a checkpoint. Bidirectional logs can reconstruct a view offline. Concurrent readers still need their own stable mapping.

## A commit protocol to test

1. Pin the branch generation and stage changes in a private view. Read your own writes. Discard the view on abort.
2. Freeze the candidate before diffing it. Stop further mutations through children, open descriptors and writable mappings or reject the freeze. Bind approval to the candidate, base and policy version.
3. Under the writer lock, validate approval and the base generation. Include ordinary writes through guest and host paths. Reject unsupported mounts and bypasses such as untracked writable mappings. A conflict leaves the public tree untouched.
4. Publish a single reference to the completed view. Readers must acquire a stable reference before walking paths and keep it through the operation. Test a stalled reader across publication and reclamation. A pointer swap alone cannot protect a reader still using old pages.
5. Deliver notifications after publication. Reclaim pages only when no reader, branch or retained checkpoint needs them. Test how a disconnected VM releases pins and how a host NFS client invalidates cached data. Limit guarantees to participating readers until verified.

Start with atomic visibility during a running session. Specify crash recovery and persistence separately. A successful publish need not imply that the host has flushed data to disk.

## What would convince us?

- **Correctness.** Repeat the pair test with a host writer, two competing commits, a policy rejection, a late child write, exhausted storage and an abort. Check that rejected edits emit no public events. Race a stale approval against a host rename.
- **Cost.** Compare whole-file operations with open/read/close and temporary-file-plus-rename. Record latency, VFS requests, VM exits, bytes copied and conflict rates. Compare direct reads with and without a concurrent publisher using [nanostat](../src/nanostat/nanostat).
- **Space.** Track pages unique to a branch, pages shared with other views and pages retained solely by readers. Measure what pruning actually releases. Distinguish reusable space inside nanofs from blocks returned to the host.

The first useful result could be a conditional whole-file write that prevents a stale agent edit. It can ship independently of process-wide transactions if the larger experiment proves too costly.
