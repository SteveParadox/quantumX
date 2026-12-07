---------------------------- MODULE Session ----------------------------
EXTENDS Naturals, FiniteSets
CONSTANTS Sessions, MaxSeq, UnsafeAuth, UnsafeReplay, UnsafeRevive
VARIABLES phase, authenticated, next, delivered, invalidated, closeCount, violation
vars == <<phase, authenticated, next, delivered, invalidated, closeCount, violation>>
Directions == {"c2s", "s2c"}
Terminal == {"closed", "failed"}
Init == /\ phase = [s \in Sessions |-> "handshake"]
        /\ authenticated = {}
        /\ next = [s \in Sessions |-> [d \in Directions |-> 0]]
        /\ delivered = [s \in Sessions |-> [d \in Directions |-> [n \in 0..MaxSeq |-> 0]]]
        /\ invalidated = {}
        /\ closeCount = [s \in Sessions |-> 0]
        /\ violation = FALSE
Authenticate(s) == /\ phase[s] = "handshake"
                   /\ phase' = [phase EXCEPT ![s] = "ready"]
                   /\ authenticated' = authenticated \cup {s}
                   /\ UNCHANGED <<next, delivered, invalidated, closeCount, violation>>
Ready(s) == /\ phase[s] = "ready"
            /\ phase' = [phase EXCEPT ![s] = "established"]
            /\ UNCHANGED <<authenticated, next, delivered, invalidated, closeCount, violation>>
Receive(s,d,n,origin,valid) ==
 /\ (phase[s] = "established" \/ UnsafeAuth)
 /\ ((valid /\ s \in authenticated /\ origin = s) \/ UnsafeAuth)
 /\ (n = next[s][d] \/ UnsafeReplay)
 /\ next[s][d] <= MaxSeq
 /\ delivered[s][d][n] < 2
 /\ delivered' = [delivered EXCEPT ![s][d][n] = @ + 1]
 /\ next' = [next EXCEPT ![s][d] = IF UnsafeReplay THEN @ ELSE @ + 1]
 /\ violation' = (violation \/ ~(phase[s] = "established" /\ s \in authenticated /\ valid /\ origin = s))
 /\ UNCHANGED <<phase, authenticated, invalidated, closeCount>>
Close(s) == /\ phase[s] = "established"
            /\ phase' = [phase EXCEPT ![s] = "closing"]
            /\ closeCount' = [closeCount EXCEPT ![s] = @ + 1]
            /\ invalidated' = invalidated \cup {s}
            /\ UNCHANGED <<authenticated, next, delivered, violation>>
Finish(s) == /\ phase[s] = "closing"
             /\ phase' = [phase EXCEPT ![s] = "closed"]
             /\ UNCHANGED <<authenticated, next, delivered, invalidated, closeCount, violation>>
Fail(s) == /\ phase[s] \notin Terminal
           /\ phase' = [phase EXCEPT ![s] = "failed"]
           /\ invalidated' = invalidated \cup {s}
           /\ UNCHANGED <<authenticated, next, delivered, closeCount, violation>>
Revive(s) == /\ UnsafeRevive /\ phase[s] \in Terminal
             /\ phase' = [phase EXCEPT ![s] = "established"]
             /\ UNCHANGED <<authenticated, next, delivered, invalidated, closeCount, violation>>
Next == \E s \in Sessions : Authenticate(s) \/ Ready(s) \/ Close(s) \/ Finish(s) \/ Fail(s) \/ Revive(s)
        \/ (\E d \in Directions, n \in 0..MaxSeq, origin \in Sessions, valid \in BOOLEAN : Receive(s,d,n,origin,valid))
Spec == Init /\ [][Next]_vars /\ (\A s \in Sessions : WF_vars(Fail(s)))
Authentication == ~violation
Replay == \A s \in Sessions, d \in Directions, n \in 0..MaxSeq : delivered[s][d][n] <= 1
TerminalSticky == \A s \in invalidated : phase[s] \in Terminal \cup {"closing"}
SingleCloser == \A s \in Sessions : closeCount[s] <= 1
EventuallyTerminated == <> (\A s \in Sessions : phase[s] \in Terminal)
=============================================================================
