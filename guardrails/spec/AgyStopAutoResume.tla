------------------------ MODULE AgyStopAutoResume ------------------------
(* State machine for agent-guard AGY Stop hook transient-error auto-resume.
 *
 * Proves:
 *   1. Bounded consecutive retries without forward progress (no retry storms).
 *   2. Hard per-window cap even under intermittent progress oscillation.
 *   3. Fatal errors and normal stops never auto-continue.
 *   4. Unknown transcript progress never resets consecutive retries mid-window.
 *   5. Proven forward progress resets consecutive retries so a long session can
 *      recover from multiple isolated transient glitches within the window cap.
 *)
EXTENDS Naturals

CONSTANTS MaxConsecutive,
          MaxPerWindow,
          MaxStep,
          MaxEvents

VARIABLES progressStep,        \* actual highest completed PLANNER/USER/GENERIC step
          lastProgressStep,    \* recorded progressStep in persisted retry state
          hasProgressStep,     \* whether persisted state has a recorded progressStep
          consecutive,         \* consecutive retries without proven progress
          windowCount,         \* retries recorded in current sliding window
          lastDecision,        \* "none" | "allow" | "continue"
          lastReasonKind,      \* "none" | "normal" | "fatal" | "transient"
          stalledCount,        \* retries issued since progressStep last changed
          events               \* total modeled steps (bounds state space)

vars == <<progressStep, lastProgressStep, hasProgressStep, consecutive,
          windowCount, lastDecision, lastReasonKind, stalledCount, events>>

TypeOK ==
    /\ progressStep \in 0..MaxStep
    /\ lastProgressStep \in 0..MaxStep
    /\ hasProgressStep \in BOOLEAN
    /\ consecutive \in 0..MaxConsecutive
    /\ windowCount \in 0..MaxPerWindow
    /\ lastDecision \in {"none", "allow", "continue"}
    /\ lastReasonKind \in {"none", "normal", "fatal", "transient"}
    /\ stalledCount \in 0..MaxConsecutive
    /\ events \in 0..MaxEvents

Init ==
    /\ progressStep = 0
    /\ lastProgressStep = 0
    /\ hasProgressStep = FALSE
    /\ consecutive = 0
    /\ windowCount = 0
    /\ lastDecision = "none"
    /\ lastReasonKind = "none"
    /\ stalledCount = 0
    /\ events = 0

\* Agent makes forward progress (new PLANNER_RESPONSE / USER_INPUT / GENERIC step).
ModelProgress ==
    /\ events < MaxEvents
    /\ progressStep < MaxStep
    /\ progressStep' = progressStep + 1
    /\ stalledCount' = 0
    /\ events' = events + 1
    /\ UNCHANGED <<lastProgressStep, hasProgressStep, consecutive, windowCount,
                   lastDecision, lastReasonKind>>

\* Sliding window expires (time advances past windowSec).
WindowExpire ==
    /\ events < MaxEvents
    /\ windowCount > 0
    /\ windowCount' = 0
    /\ consecutive' = 0
    /\ stalledCount' = 0
    /\ events' = events + 1
    /\ UNCHANGED <<progressStep, lastProgressStep, hasProgressStep,
                   lastDecision, lastReasonKind>>

\* Stop hook fires for normal turn completion (NO_TOOL_CALL, USER_CANCELED, etc.).
StopNormal ==
    /\ events < MaxEvents
    /\ lastDecision' = "allow"
    /\ lastReasonKind' = "normal"
    /\ events' = events + 1
    /\ UNCHANGED <<progressStep, lastProgressStep, hasProgressStep, consecutive,
                   windowCount, stalledCount>>

\* Stop hook fires for a fatal/non-transient error (429 quota, 401/403 auth, 400).
StopFatalError ==
    /\ events < MaxEvents
    /\ lastDecision' = "allow"
    /\ lastReasonKind' = "fatal"
    /\ events' = events + 1
    /\ UNCHANGED <<progressStep, lastProgressStep, hasProgressStep, consecutive,
                   windowCount, stalledCount>>

\* Stop hook fires for a retryable transient upstream error (e.g. 404 NOT_FOUND,
\* 500/502/503/504, stream EOF), with transcript progress either readable or unreadable.
StopTransientError(progressKnown) ==
    /\ events < MaxEvents
    /\ LET effectiveConsecutive ==
               IF windowCount = 0 THEN 0
               ELSE IF progressKnown /\ hasProgressStep /\ progressStep > lastProgressStep THEN 0
               ELSE consecutive
       IN
       IF effectiveConsecutive < MaxConsecutive /\ windowCount < MaxPerWindow THEN
           /\ consecutive' = effectiveConsecutive + 1
           /\ windowCount' = windowCount + 1
           /\ lastDecision' = "continue"
           /\ lastReasonKind' = "transient"
           /\ stalledCount' = IF effectiveConsecutive = 0 THEN 1 ELSE stalledCount + 1
           /\ IF progressKnown THEN
                  /\ lastProgressStep' = progressStep
                  /\ hasProgressStep' = TRUE
              ELSE
                  /\ UNCHANGED <<lastProgressStep, hasProgressStep>>
       ELSE
           /\ consecutive' = effectiveConsecutive
           /\ lastDecision' = "allow"
           /\ lastReasonKind' = "transient"
           /\ UNCHANGED <<windowCount, lastProgressStep, hasProgressStep, stalledCount>>
    /\ events' = events + 1
    /\ UNCHANGED <<progressStep>>

Done ==
    /\ events = MaxEvents
    /\ UNCHANGED vars

Next ==
    \/ ModelProgress
    \/ WindowExpire
    \/ StopNormal
    \/ StopFatalError
    \/ StopTransientError(TRUE)
    \/ StopTransientError(FALSE)
    \/ Done

Spec == Init /\ [][Next]_vars

\* Safety Invariants
BoundedConsecutive == consecutive <= MaxConsecutive
BoundedWindow == windowCount <= MaxPerWindow
BoundedStall == stalledCount <= MaxConsecutive
NoContinueOnNonTransient ==
    (lastReasonKind \in {"normal", "fatal"}) => (lastDecision = "allow")
==========================================================================
