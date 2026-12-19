# SENTRY-NG demo script (about 6 minutes)

## Before the professor arrives

1. Open Ubuntu and run:
   ```
   cd ~/sentry-ng
   sudo bash scripts/sentry.sh start
   ```
2. Open http://localhost:5000, sign in and choose **Live Demo**.
3. First time only: press **Create it** to add the website policy.
4. If the attacker is still blocked from practice, press **Unblock**. Then set **Protection** to **Off**.
5. Press **Presentation view**. It opens in its own tab. Press **Enter full screen** there.

## The demo

Choose the speed at the top right of the five steps. **Slow** shows each step for about 4 seconds. **Step by step**
waits until you press **Next step**, so you can talk as long as you like. **Real time** shows it as it happens.

| Step | Click | Say |
|---|---|---|
| 1 | Nothing yet | "This is Rydex, a car-rental website I built last semester. It runs inside a software-defined network with two OpenFlow switches. These are normal visitors." |
| 2 | **Attack website** (protection off) | "This machine is now flooding the site with fake requests. The system sees it, but protection is off, so nothing stops it. Look at the page load time." |
| 3 | Wait for the attack to end, about 30 s | "Every fake request got through, and real visitors paid for it." |
| 4 | **Protection: On**, then **Attack website** | "Same attack, same network. Now it detects, decides and blocks by itself. This is slow motion. The real times are printed next to each step." |
| 5 | Wait for **Recovered** | "The website is loading normally again, and the attacker is still blocked. The rule is on the attacker's own switch, so the traffic never reaches the website." |
| 6 | Point at the red box, or scroll to **Attacking device** | "This is the machine behind it: its address, switch and port, the software it used, and why it was flagged. The switch is counting every packet it drops." |
| 7 | **Test its access** | "I am asking the blocked machine to open the website now." Wait 3 seconds for **Access refused**. "It cannot." |
| 8 | **Unblock**, then **Test its access** | "It stays blocked until the administrator decides. Now it can connect again." The box says **Access works**. |
| 9 | **With and without protection**, then **Save as PDF** | "The two runs side by side, and a report to keep." |
| 10 | Optional, last: **Sneaky attack** (about 1 minute) | "This one stays under the fixed limit. Adaptive detection learned this machine's normal rate and notices the change." |
| 11 | Optional: **3 machines** | "Each machine stays under the limit, so judged alone none of them would be caught. The system adds them up and blocks all three." Then **Unblock all**. |
| 12 | Optional: **Password guessing** | "Only 6 requests a second, but every one is a wrong password. The system counts failed logins too." |

Missed something? **Replay** shows the last attack again without running a new one.
There is nothing to set up: visitors start by themselves, each attack uses the right detection method, and a block
started from this page lasts until you press **Unblock**, even though the policy says 30 seconds.

## Likely questions

**Is this real or an animation?** The traffic, measurements and OpenFlow rules are real. The moving dots only
illustrate which paths are carrying traffic. To prove the block, run this while the attacker is blocked:
`sudo ovs-ofctl -O OpenFlow13 dump-flows s1 table=0`

**Why not protect the live website on the internet?** SENTRY-NG can only block traffic that crosses switches it
controls. Flooding the public site would also hit a shared hosting company's servers.

**What does Recovered mean?** A visitor's page load is measured every second. The step is ticked after two normal
seconds in a row following the block. The attacker can still be blocked at that point.

**How does it know the requests are fake?** By rate. One machine sends far more than the policy allows, for several
seconds in a row. It also counts failed logins. It does not read the content or recognise a bot that browses slowly.

**Can an attacker hide its software name?** Yes. The name is supporting detail for the administrator. The block is
decided by the measured rate only.

**What if the switch restarts while a machine is blocked?** The engine notices the missing rule and installs it again.

**What about an attack from many machines?** It adds up machines that each send more than a quarter of the limit, and
blocks them when together they pass one and a half times the limit. We tested it with three machines. Thousands of
machines that each look like a normal visitor would still get through.

**Could it block a real visitor?** A short burst does not trigger it, because the rate must stay high. The administrator
can unblock a machine with one click, and protected machines such as the server and the admin workstation are never blocked automatically.

**What does SDN add over a normal firewall?** One controller sees and programs every switch, so the block goes on the
switch nearest the attacker instead of at the website's door.

**What if the controller fails?** An installed block stays on the switch. This was tested in the resilience suite.

**Why is the link 10 Mbit/s?** It represents a small hosting plan. On an unlimited virtual link this flood would
hardly slow anything down.

## If something goes wrong

* A button is greyed out: read the line under the buttons, which gives the reason. Usually the last attack is still recovering.
* **Connection lost** appears at the top: the web page cannot reach SENTRY-NG. Check the Ubuntu window, then stop and start.
* The website preview is empty: another program may be using port 8080. The rest of the demo still works.
* Anything else: `sudo bash scripts/sentry.sh stop`, then `start`.
