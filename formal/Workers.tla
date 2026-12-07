----------------------------- MODULE Workers -----------------------------
EXTENDS Naturals, FiniteSets
CONSTANTS Lanes, Jobs, Capacity, UnsafeRelease
VARIABLES active, cancelled, occupied
vars == <<active, cancelled, occupied>>
Init == /\ active = [l \in Lanes |-> {}]
        /\ cancelled = [l \in Lanes |-> {}]
        /\ occupied = [l \in Lanes |-> 0]
Submit(l,j) == /\ j \notin active[l]
               /\ occupied[l] < Capacity
               /\ active' = [active EXCEPT ![l] = @ \cup {j}]
               /\ occupied' = [occupied EXCEPT ![l] = @ + 1]
               /\ UNCHANGED cancelled
Cancel(l,j) == /\ j \in active[l] \ cancelled[l]
               /\ cancelled' = [cancelled EXCEPT ![l] = @ \cup {j}]
               /\ occupied' = [occupied EXCEPT ![l] = IF UnsafeRelease THEN @ - 1 ELSE @]
               /\ UNCHANGED active
Complete(l,j) == /\ j \in active[l]
                 /\ active' = [active EXCEPT ![l] = @ \ {j}]
                 /\ cancelled' = [cancelled EXCEPT ![l] = @ \ {j}]
                 /\ occupied' = [occupied EXCEPT ![l] = Cardinality(active[l] \ {j})]
Next == \E l \in Lanes, j \in Jobs : Submit(l,j) \/ Cancel(l,j) \/ Complete(l,j)
Spec == Init /\ [][Next]_vars
Bounded == \A l \in Lanes : Cardinality(active[l]) <= Capacity
Accounting == \A l \in Lanes : occupied[l] = Cardinality(active[l])
=============================================================================
