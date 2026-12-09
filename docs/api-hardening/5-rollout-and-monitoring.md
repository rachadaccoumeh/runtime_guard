# 5. Rollout and monitoring

The goal: add each check without downtime, and without a real user who notices it.

## 5.1 Three steps for each check

| Step | The server does | How long |
|---|---|---|
| **1. Log only** | does the check, writes the result, accepts the request | until most users have the new app version |
| **2. Warn** | as step 1, plus an alert when failures increase; optional: a soft message in the app | a short time, to find false failures |
| **3. Enforce** | refuses a request that fails | permanent |

- Use a **switch for each check** on the server (for example: proof, pin report, proof id, limits).
  You can then turn one check back to "log only" in seconds if real users are blocked.
- Change one switch at a time. Wait and read the logs before the next one.

## 5.2 Old app versions

- New fields are optional until the old versions are gone (file 2.10).
- Measure: what share of requests come from each app version?
- When the old share is small (a **forced update** with a minimum version helps, or wait), then enforce.
- Use staged rollout in the stores. Stop the rollout when the logs show a problem.

## 5.3 When a service is down

The proof services (and other services that give a proof) can be slow or down.

- Decide this for each action **before** enforce: refuse, or accept and mark the record for review.
- Never block all users because a third-party service is down.
- A missing proof because of an outage and a missing proof because of an attack must look
  different in the logs (error from the service vs no token at all).

## 5.4 Signs of an attack

Watch the logs for:

- requests with **unknown or invented values** (tenant, user, device, `0`, test words);
- requests **without** the app's normal fields (no location, no version, no device);
- **many fast requests** from one IP address, key or device (for example one each second);
- the **same proof, image or token** sent more than one time;
- crash or analytics reports from **code or a version that you did not release**. Any copy of
  the app can send reports with your app id and a real version number. Monitoring data is a
  signal, not proof: only the device and app proof (file 1) tells your real builds apart;
- many failures and then one success (someone tests what passes);
- requests from IP addresses or countries where you have no users;
- proof failures for one user or one device only.

## 5.5 What to do when you see one

1. **Do not delete anything.** Export the logs (with IP address, User-Agent, key, time). Stop the
   automatic deletion of the affected logs until the case is closed (a hold, file 7.3).
2. Find which key or token the calls used. Who has that key?
3. Block the source at once if it is harmful (IP address, key, user token).
4. Rotate the key that was used.
5. Check the data: were records made or changed by these calls? Mark them.
6. Write down the facts only: time, values, counts. Do not guess who did it.
7. Close the gap with the server rules (file 2), then check the logs again.

## 5.6 Regular checks

- Each week: failure counts for each check, top IP addresses, requests with unknown values.
- Each month: console members, debug tokens, keys and their age (file 4), and the people who
  can read the logs (file 7.4).
- Each release: the checklist.
