---------------------------- MODULE RexResume ----------------------------
(* State machine for rex-resume: continuous snapshots, boot/restart detection,
 * crash-safe restore (surviving both mid-restore process crashes and double
 * reboots), cooperation with Rex native resume, and safe skipping of
 * user-occupied blocks.
 *)
EXTENDS Naturals, FiniteSets

CONSTANTS Blocks,      \* Rex terminal blocks
          MaxEpoch     \* Maximum reboot / rex-restart epoch to explore

VARIABLES boot,           \* current machine boot epoch (1..MaxEpoch)
          rexInst,        \* current Rex server instance epoch (1..MaxEpoch)
          snapBoot,       \* boot epoch of persisted snapshot.json (0 = none)
          snapInst,       \* rexInst of persisted snapshot.json (0 = none)
          snapBlocks,     \* set of blocks recorded as running agents in snapshot.json
          restoredBoot,   \* boot epoch marked complete in state.json
          restoredInst,   \* rexInst marked complete in state.json
          handledBoot,    \* boot epoch of persisted per-block handled journal
          handledInst,    \* rexInst of persisted per-block handled journal
          handled,        \* durable set of blocks already handled in (handledBoot, handledInst)
          restoring,      \* TRUE while restore holds exclusive flock
          blockState,     \* [Blocks -> {"shell", "agent_saved", "agent_native", "user_busy"}]
          launchCount,    \* [Blocks -> 0..2] launches performed by rex-resume in this epoch
          notifyCount     \* [Blocks -> 0..2] reboot/restart notices sent in this epoch

vars == <<boot, rexInst, snapBoot, snapInst, snapBlocks, restoredBoot, restoredInst,
          handledBoot, handledInst, handled, restoring, blockState, launchCount, notifyCount>>

BlockStates == {"shell", "agent_saved", "agent_native", "user_busy"}

\* A restore is pending if we have a snapshot from an older (boot, rexInst)
\* and have not yet finished restoring for the current (boot, rexInst).
PendingRestore ==
    /\ snapBoot > 0
    /\ (snapBoot /= boot \/ snapInst /= rexInst)
    /\ (restoredBoot /= boot \/ restoredInst /= rexInst)

\* Effective handled set for the current (boot, rexInst).
HandledNow ==
    IF handledBoot = boot /\ handledInst = rexInst THEN handled ELSE {}

TypeOK ==
    /\ boot \in 1..MaxEpoch
    /\ rexInst \in 1..MaxEpoch
    /\ snapBoot \in 0..MaxEpoch
    /\ snapInst \in 0..MaxEpoch
    /\ snapBlocks \subseteq Blocks
    /\ restoredBoot \in 0..MaxEpoch
    /\ restoredInst \in 0..MaxEpoch
    /\ handledBoot \in 0..MaxEpoch
    /\ handledInst \in 0..MaxEpoch
    /\ handled \subseteq Blocks
    /\ restoring \in BOOLEAN
    /\ blockState \in [Blocks -> BlockStates]
    /\ launchCount \in [Blocks -> 0..2]
    /\ notifyCount \in [Blocks -> 0..2]

Init ==
    /\ boot = 1
    /\ rexInst = 1
    /\ snapBoot = 0
    /\ snapInst = 0
    /\ snapBlocks = {}
    /\ restoredBoot = 1
    /\ restoredInst = 1
    /\ handledBoot = 1
    /\ handledInst = 1
    /\ handled = {}
    /\ restoring = FALSE
    /\ blockState = [b \in Blocks |-> "agent_saved"]
    /\ launchCount = [b \in Blocks |-> 0]
    /\ notifyCount = [b \in Blocks |-> 0]

\* Periodic snapshot tick: guarded so it NEVER runs while restoring or while a
\* restore is still pending for the current (boot, rexInst).
SnapshotTick ==
    /\ ~restoring
    /\ ~PendingRestore
    /\ snapBoot' = boot
    /\ snapInst' = rexInst
    /\ snapBlocks' = {b \in Blocks : blockState[b] \in {"agent_saved", "agent_native"}}
    /\ UNCHANGED <<boot, rexInst, restoredBoot, restoredInst, handledBoot, handledInst,
                   handled, restoring, blockState, launchCount, notifyCount>>

\* User intentionally quits an agent back to a plain shell before a reboot.
UserExitsAgent(b) ==
    /\ ~restoring
    /\ ~PendingRestore
    /\ blockState[b] \in {"agent_saved", "agent_native"}
    /\ blockState' = [blockState EXCEPT ![b] = "shell"]
    /\ UNCHANGED <<boot, rexInst, snapBoot, snapInst, snapBlocks, restoredBoot, restoredInst,
                   handledBoot, handledInst, handled, restoring, launchCount, notifyCount>>

\* Machine reboot (can happen at any time, even mid-restore = double reboot!).
MachineReboot ==
    /\ boot < MaxEpoch
    /\ rexInst < MaxEpoch
    /\ boot' = boot + 1
    /\ rexInst' = rexInst + 1
    /\ restoring' = FALSE
    /\ \E nextState \in [Blocks -> {"shell", "agent_native"}] :
           blockState' = nextState
    /\ launchCount' = [b \in Blocks |-> 0]
    /\ notifyCount' = [b \in Blocks |-> 0]
    /\ UNCHANGED <<snapBoot, snapInst, snapBlocks, restoredBoot, restoredInst,
                   handledBoot, handledInst, handled>>

\* Rex server restart on the same boot (e.g. upgrade or crash recovery).
RexRestart ==
    /\ rexInst < MaxEpoch
    /\ rexInst' = rexInst + 1
    /\ restoring' = FALSE
    /\ \E nextState \in [Blocks -> {"shell", "agent_native"}] :
           blockState' = nextState
    /\ launchCount' = [b \in Blocks |-> 0]
    /\ notifyCount' = [b \in Blocks |-> 0]
    /\ UNCHANGED <<boot, snapBoot, snapInst, snapBlocks, restoredBoot, restoredInst,
                   handledBoot, handledInst, handled>>

\* User manually starts another command in an idle shell before restore reaches it.
UserStartsOther(b) ==
    /\ blockState[b] = "shell"
    /\ b \notin HandledNow
    /\ blockState' = [blockState EXCEPT ![b] = "user_busy"]
    /\ UNCHANGED <<boot, rexInst, snapBoot, snapInst, snapBlocks, restoredBoot, restoredInst,
                   handledBoot, handledInst, handled, restoring, launchCount, notifyCount>>

\* Restore begins when a restore is pending. Reuses durable handled journal if
\* retrying after a crash on the same (boot, rexInst); resets journal on new epoch.
StartRestore ==
    /\ ~restoring
    /\ PendingRestore
    /\ restoring' = TRUE
    /\ IF handledBoot = boot /\ handledInst = rexInst
       THEN UNCHANGED <<handledBoot, handledInst, handled>>
       ELSE /\ handledBoot' = boot
            /\ handledInst' = rexInst
            /\ handled' = {}
    /\ UNCHANGED <<boot, rexInst, snapBoot, snapInst, snapBlocks, restoredBoot, restoredInst,
                   blockState, launchCount, notifyCount>>

\* rex-resume process crashes or is killed mid-restore; lock releases, journal survives.
CrashMidRestore ==
    /\ restoring
    /\ restoring' = FALSE
    /\ UNCHANGED <<boot, rexInst, snapBoot, snapInst, snapBlocks, restoredBoot, restoredInst,
                   handledBoot, handledInst, handled, blockState, launchCount, notifyCount>>

\* Restore one saved block and durably record it in handled before moving on.
RestoreBlock(b) ==
    /\ restoring
    /\ b \in snapBlocks
    /\ b \notin handled
    /\ handled' = handled \cup {b}
    /\ IF blockState[b] = "shell" THEN
          /\ blockState' = [blockState EXCEPT ![b] = "agent_saved"]
          /\ launchCount' = [launchCount EXCEPT ![b] = @ + 1]
          /\ notifyCount' = [notifyCount EXCEPT ![b] = @ + 1]
       ELSE IF blockState[b] = "agent_native" THEN
          /\ blockState' = blockState
          /\ launchCount' = launchCount
          /\ notifyCount' = [notifyCount EXCEPT ![b] = @ + 1]
       ELSE \* user_busy: skip safely
          /\ blockState' = blockState
          /\ launchCount' = launchCount
          /\ notifyCount' = notifyCount
    /\ UNCHANGED <<boot, rexInst, snapBoot, snapInst, snapBlocks, restoredBoot, restoredInst,
                   handledBoot, handledInst, restoring>>

\* Finish restore only after every saved block has been handled; atomically
\* mark (restoredBoot, restoredInst) and take a fresh snapshot for the new epoch.
FinishRestore ==
    /\ restoring
    /\ snapBlocks \subseteq handled
    /\ restoring' = FALSE
    /\ restoredBoot' = boot
    /\ restoredInst' = rexInst
    /\ snapBoot' = boot
    /\ snapInst' = rexInst
    /\ snapBlocks' = {b \in Blocks : blockState[b] \in {"agent_saved", "agent_native"}}
    /\ UNCHANGED <<boot, rexInst, handledBoot, handledInst, handled,
                   blockState, launchCount, notifyCount>>

Next ==
    \/ SnapshotTick
    \/ MachineReboot
    \/ RexRestart
    \/ StartRestore
    \/ CrashMidRestore
    \/ FinishRestore
    \/ \E b \in Blocks : UserExitsAgent(b) \/ UserStartsOther(b) \/ RestoreBlock(b)

Spec == Init /\ [][Next]_vars

\* ---- Invariants ----

NoSnapshotClobberBeforeRestore ==
    PendingRestore => (snapBoot /= boot \/ snapInst /= rexInst)

NoDoubleLaunch ==
    \A b \in Blocks : launchCount[b] <= 1

NoDoubleNotify ==
    \A b \in Blocks : notifyCount[b] <= 1

NeverClobbersUserBusy ==
    \A b \in Blocks : blockState[b] = "user_busy" => (launchCount[b] = 0 /\ notifyCount[b] = 0)

NativeNeverDoubleLaunched ==
    \A b \in Blocks : blockState[b] = "agent_native" => launchCount[b] = 0

RestoredBlocksConsistent ==
    (~restoring /\ restoredBoot = boot /\ restoredInst = rexInst /\ handledBoot = boot /\ handledInst = rexInst) =>
        \A b \in handled :
            blockState[b] = "user_busy" \/ notifyCount[b] = 1
==========================================================================
