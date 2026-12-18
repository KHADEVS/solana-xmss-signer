------------------------------- MODULE Signer -------------------------------
\* The leaf record of core/xmss_signer.c, and what a key lets out from it.
\*
\* The record is two copies, each on a flash page of its own. xs_load reads the valid copy of
\* the key in the slot with the higher sequence number, and writes it over the other copy if
\* the two differ. Every change is written to both copies, copy 0 then copy 1, before anything
\* it allows leaves the signer.
\*
\* What can go wrong, and does here:
\*   - power is lost at any step. A write cut short leaves its page blank or unreadable (the
\*     check over the record catches a torn page; the model takes it as always caught, the
\*     check is 32 bits);
\*   - a page goes blank or unreadable at rest, at any moment (MaxLoss times);
\*   - the slot is given to another key and back, the record staying where it was;
\*   - the host is free: any message, any counter, any command, any number of times, in any
\*     order. Every counter of the model is one whose salt is accepted: the others are
\*     refused before anything is written.
\*
\* A person is not free. The device holds no record of a key after a restore, a reinstall, the
\* loss of both copies or another key's use of the slot, and then it cannot know which leaves
\* the key has used. It asks the person for the first leaf, and the person answers above every
\* leaf the key has used: the guard marked PERSON. The variant "person_forgets" takes the
\* guard away, to show that nothing else stands in for it.
\*
\* given holds every (key, leaf, message) whose salt base left the signer, and opened every
\* (key, leaf, message, counter) whose chains were opened, on every install and whatever
\* happened to the flash since. The invariants say:
\*
\*   OneSalt     a leaf of a key opens its chains for one (message, counter) only;
\*   OneMessage  a leaf of a key is spoken of, salt base or chains, for one message only;
\*   NotBelow    once a first leaf N is set, nothing below N leaves the signer, for as long as
\*               the device keeps the record.
\*
\* Variant "built" is the code. Each other variant plants one fault, to show that the model
\* finds what it is meant to find.

EXTENDS Naturals, FiniteSets, TLC

CONSTANTS Keys, Msgs, Counters,   \* sets of model values
          NoKey, NoMsg, NoCounter, \* model values: the fields of a page that holds no record
          Leaves,                  \* a key has leaves 0 .. Leaves - 1
          MaxSeq, MaxLoss, Variant

Variants == {"built",
             "release_first",     \* the salt base leaves before the leaf is reserved in flash
             "sign_first",        \* the chains open before the counter is written
             "one_copy",          \* a change is written to one copy only
             "no_repair",         \* reading does not write the latest copy over the other
             "other_key",         \* a valid record of another key is taken for this key's
             "second_salt",       \* a signed leaf opens for another counter
             "takes_reserved",    \* a new message takes over the leaf reserved for another
             "start_down",        \* a first leaf below the next one is written
             "keeps_reservation", \* a first leaf set at the next one keeps the reservation below
             "person_forgets"}    \* no fault of the code: the person sets any first leaf
ASSUME Variant \in Variants

VARIABLES flash,   \* the two pages
          cur,     \* the key in the slot
          run,     \* the call in progress, lost with the power
          given, opened,
          floor,   \* per key: the first leaf set since the device last had no record of it
          below,   \* something left the signer below floor
          lost     \* pages lost at rest so far

vars == <<flash, cur, run, given, opened, floor, below, lost>>

\* ---- pages ---------------------------------------------------------------

Page == [kind : {"blank", "bad", "rec"}, seq : 0..(MaxSeq + 1), key : Keys \cup {NoKey},
         next : 0..Leaves, status : {"idle", "reserved", "signed"},
         msg : Msgs \cup {NoMsg}, c : Counters \cup {NoCounter}]

NoRecord(kind) == [kind |-> kind, seq |-> 0, key |-> NoKey, next |-> 0, status |-> "idle",
                   msg |-> NoMsg, c |-> NoCounter]
Blank == NoRecord("blank")   \* never written, or erased to zeros
Bad == NoRecord("bad")       \* written and unreadable
Damage == {Blank, Bad}

Max(a, b) == IF a > b THEN a ELSE b

\* ---- xs_load ---------------------------------------------------------------

\* A valid record of another key is not ours.
Mine(i) == flash[i].kind = "rec" /\ (flash[i].key = cur \/ Variant = "other_key")

\* The copy read: the valid one with the higher sequence number; 2 if there is none.
Best == IF Mine(0) /\ Mine(1) THEN (IF flash[1].seq > flash[0].seq THEN 1 ELSE 0)
        ELSE IF Mine(0) THEN 0
        ELSE IF Mine(1) THEN 1
        ELSE 2
Loaded == Best # 2
R == flash[Best]

NeedsRepair == Variant # "no_repair" /\ Loaded /\ flash[0] # flash[1]

\* ---- store -----------------------------------------------------------------

\* Above every record in storage, whichever key wrote it.
TopSeq == Max(IF flash[0].kind = "rec" THEN flash[0].seq ELSE 0,
              IF flash[1].kind = "rec" THEN flash[1].seq ELSE 0)

NewRecord(next, status, msg, c) ==
    [kind |-> "rec", seq |-> TopSeq + 1, key |-> cur, next |-> next, status |-> status,
     msg |-> msg, c |-> c]

\* ---- calls -----------------------------------------------------------------

\* A call reads the record first (xs_load), and the read repairs. So the model has no call
\* begin while the copies differ: Repair goes first, and can be cut like any write.

Idle == [phase |-> "idle", op |-> "none", leaf |-> 0, msg |-> NoMsg, c |-> NoCounter,
         had |-> FALSE, new |-> Blank]

Used(k) == {g.leaf : g \in {x \in given : x.key = k}} \cup
           {o.leaf : o \in {x \in opened : x.key = k}}

\* PERSON: with no record of the key on the device, the first leaf is above every leaf the
\* key has used. With a record, the person may approve anything: the code must hold alone.
PersonSays(leaf) == \/ Variant = "person_forgets"
                    \/ Loaded
                    \/ \A u \in Used(cur) : leaf > u

\* xs_load writes the latest copy over the other one before the caller goes on.
Repair == /\ run.phase = "idle"
          /\ NeedsRepair
          /\ flash' = [flash EXCEPT ![1 - Best] = R]
          /\ UNCHANGED <<cur, run, given, opened, floor, below, lost>>

\* xs_set_start. The person's answer is about the record as the call finds it.
SetStart ==
    /\ run.phase = "idle" /\ ~NeedsRepair
    /\ \E leaf \in 0..Leaves :
        /\ PersonSays(leaf)
        /\ IF /\ Loaded
              /\ Variant # "start_down"
              /\ \/ leaf < R.next
                 \/ leaf = R.next /\ (R.status = "idle" \/ Variant = "keeps_reservation")
           THEN run' = [Idle EXCEPT !.phase = "release", !.op = "setstart", !.leaf = leaf,
                                    !.had = TRUE]
           ELSE run' = [Idle EXCEPT !.phase = "store0", !.op = "setstart", !.leaf = leaf,
                                    !.had = Loaded,
                                    !.new = NewRecord(leaf, "idle", NoMsg, NoCounter)]
    \* A first leaf holds for as long as the device keeps the record: with the record gone,
    \* the one set before is gone with it, whether or not this call gets to return.
    /\ floor' = IF Loaded THEN floor ELSE [floor EXCEPT ![cur] = 0]
    /\ UNCHANGED <<flash, cur, given, opened, below, lost>>

\* xs_start. Without a record, or with every leaf spent, it refuses: nothing changes.
Start(m) ==
    /\ run.phase = "idle" /\ ~NeedsRepair
    /\ Loaded
    /\ IF R.status # "idle" /\ R.msg = m THEN
           \* The same message again: the same leaf, nothing to write.
           /\ run' = [Idle EXCEPT !.phase = "release", !.op = "start", !.msg = m,
                                  !.leaf = R.next - 1]
           /\ UNCHANGED given
       ELSE IF Variant = "takes_reserved" /\ R.status = "reserved" THEN
           /\ run' = [Idle EXCEPT !.phase = "store0", !.op = "start", !.msg = m,
                                  !.leaf = R.next - 1,
                                  !.new = NewRecord(R.next, "reserved", m, NoCounter)]
           /\ UNCHANGED given
       ELSE
           /\ R.next < Leaves
           /\ run' = [Idle EXCEPT !.phase = "store0", !.op = "start", !.msg = m,
                                  !.leaf = R.next,
                                  !.new = NewRecord(R.next + 1, "reserved", m, NoCounter)]
           /\ given' = IF Variant = "release_first"
                       THEN given \cup {[key |-> cur, leaf |-> R.next, msg |-> m]}
                       ELSE given
    /\ UNCHANGED <<flash, cur, opened, floor, below, lost>>

\* xs_finish. Without a reserved leaf, or with another counter at a signed leaf, it refuses.
Finish(c) ==
    /\ run.phase = "idle" /\ ~NeedsRepair
    /\ Loaded /\ R.status # "idle"
    /\ R.status = "signed" => (R.c = c \/ Variant = "second_salt")
    /\ IF R.status = "reserved" THEN
           \* The counter first: from here on this leaf opens at this codeword only.
           /\ run' = [Idle EXCEPT !.phase = "store0", !.op = "finish", !.c = c,
                                  !.leaf = R.next - 1, !.msg = R.msg,
                                  !.new = NewRecord(R.next, "signed", R.msg, c)]
           /\ opened' = IF Variant = "sign_first"
                        THEN opened \cup {[key |-> cur, leaf |-> R.next - 1, msg |-> R.msg,
                                           c |-> c]}
                        ELSE opened
       ELSE
           /\ run' = [Idle EXCEPT !.phase = "release", !.op = "finish", !.c = c,
                                  !.leaf = R.next - 1, !.msg = R.msg]
           /\ UNCHANGED opened
    /\ UNCHANGED <<flash, cur, given, floor, below, lost>>

Store0 == /\ run.phase = "store0"
          /\ flash' = [flash EXCEPT ![0] = run.new]
          /\ run' = [run EXCEPT !.phase = IF Variant = "one_copy" THEN "release" ELSE "store1"]
          /\ UNCHANGED <<cur, given, opened, floor, below, lost>>

Store1 == /\ run.phase = "store1"
          /\ flash' = [flash EXCEPT ![1] = run.new]
          /\ run' = [run EXCEPT !.phase = "release"]
          /\ UNCHANGED <<cur, given, opened, floor, below, lost>>

\* The call returns: what it allows leaves the signer.
Release ==
    /\ run.phase = "release"
    /\ run' = Idle
    /\ CASE run.op = "setstart" ->
              /\ floor' = [floor EXCEPT ![cur] = IF run.had THEN Max(@, run.leaf) ELSE run.leaf]
              /\ UNCHANGED <<given, opened, below>>
         [] run.op = "start" ->
              /\ given' = given \cup {[key |-> cur, leaf |-> run.leaf, msg |-> run.msg]}
              /\ below' = (below \/ run.leaf < floor[cur])
              /\ UNCHANGED <<opened, floor>>
         [] run.op = "finish" ->
              /\ opened' = opened \cup {[key |-> cur, leaf |-> run.leaf, msg |-> run.msg,
                                         c |-> run.c]}
              /\ below' = (below \/ run.leaf < floor[cur])
              /\ UNCHANGED <<given, floor>>
    /\ UNCHANGED <<flash, cur, lost>>

\* ---- what goes wrong -------------------------------------------------------

\* Power is lost: the call is gone. A write in progress leaves its page blank or unreadable;
\* a cut before the write, or after it, leaves the page as it was or as the step leaves it.
Cut == \/ /\ run.phase # "idle"
          /\ run' = Idle
          /\ \/ UNCHANGED flash
             \/ \E d \in Damage :
                   \/ run.phase = "store0" /\ flash' = [flash EXCEPT ![0] = d]
                   \/ run.phase = "store1" /\ flash' = [flash EXCEPT ![1] = d]
          /\ UNCHANGED <<cur, given, opened, floor, below, lost>>
       \/ \* in the repair a call's read was making
          /\ run.phase = "idle" /\ NeedsRepair
          /\ \E d \in Damage : flash' = [flash EXCEPT ![1 - Best] = d]
          /\ UNCHANGED <<cur, run, given, opened, floor, below, lost>>

\* A page goes bad at rest, at any moment.
Lose == /\ lost < MaxLoss
        /\ \E i \in {0, 1}, d \in Damage : flash' = [flash EXCEPT ![i] = d]
        /\ lost' = lost + 1
        /\ UNCHANGED <<cur, run, given, opened, floor, below>>

\* The slot is given to another key. Its record stays where it was.
NewKey == /\ run.phase = "idle"
          /\ \E k \in Keys \ {cur} : cur' = k
          /\ UNCHANGED <<flash, run, given, opened, floor, below, lost>>

\* ---- the system ------------------------------------------------------------

Init == /\ flash = [i \in {0, 1} |-> Blank]
        /\ cur \in Keys
        /\ run = Idle
        /\ given = {} /\ opened = {}
        /\ floor = [k \in Keys |-> 0]
        /\ below = FALSE
        /\ lost = 0

Next == \/ Repair
        \/ SetStart
        \/ \E m \in Msgs : Start(m)
        \/ \E c \in Counters : Finish(c)
        \/ Store0 \/ Store1 \/ Release
        \/ Cut \/ Lose \/ NewKey

Spec == Init /\ [][Next]_vars

Bounded == flash[0].seq <= MaxSeq /\ flash[1].seq <= MaxSeq

Symmetry == Permutations(Keys) \cup Permutations(Msgs) \cup Permutations(Counters)

\* ---- what must hold --------------------------------------------------------

TypeOK == /\ flash \in [{0, 1} -> Page]
          /\ cur \in Keys
          /\ run.phase \in {"idle", "store0", "store1", "release"}
          /\ run.op \in {"none", "setstart", "start", "finish"}
          /\ run.new \in Page
          /\ floor \in [Keys -> 0..Leaves]
          /\ below \in BOOLEAN
          /\ lost \in 0..MaxLoss

OneSalt == \A a, b \in opened :
               (a.key = b.key /\ a.leaf = b.leaf) => (a.msg = b.msg /\ a.c = b.c)

Said == given \cup {[key |-> o.key, leaf |-> o.leaf, msg |-> o.msg] : o \in opened}
OneMessage == \A a, b \in Said : (a.key = b.key /\ a.leaf = b.leaf) => a.msg = b.msg

NotBelow == ~below

\* Not an invariant: reach.cfg expects TLC to break it, which shows that in this model a key
\* does sign at a leaf and go on to the next.
NotReached == ~ \E k \in Keys :
                  /\ \E o \in opened : o.key = k /\ o.leaf = 0
                  /\ \E g \in given : g.key = k /\ g.leaf = 1

=============================================================================
