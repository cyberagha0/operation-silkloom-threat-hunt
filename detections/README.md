# Appendix B: Detection rules

Ten rules built from this case. Each was replayed against 18 to 25 October 2026 in the range workspace.

They are written as scheduled analytics. To replay one, add `| where OriginalTime between (datetime(2026-10-18) .. datetime(2026-10-26))` after each table name.

[Back to the report](../README.md)

| Rule | What it catches | Replay result | Known false positives |
|---|---|---|---|
| [D1](D01.kql) | Flowise process starts a shell (parent matched by PID) | Both shells, 0 false alarms | Legitimate plugins that shell out |
| [D2](D02.kql) | Reset-token takeover chain | All 12 cycles from one address, 0 false alarms | Test suites that reset passwords |
| [D3](D03.kql) | Program run from /tmp, /var/tmp or /dev/shm | 5 runs of 3 implants, 0 false alarms | Installers; allow-list by hash |
| [D4](D04.kql) | Regular beacon to one outside address | 48 hours flagged from 03:00, 0 false alarms | Busy interactive hours break regularity |
| [D5](D05.kql) | sudo to root running an interpreter | 5 of 5 (one denied), 0 false alarms | Admins using sudo node or python |
| [D6](D06.kql) | Storage account key used from a public address | 57 of 57, 0 false alarms | Emergency admin use from a public IP |
| [D7](D07.kql) | Database login from a new remote source | 5 remote app_reader logins, 0 false alarms | Misses local logins on lk-pg01 |
| [D8](D08.kql) | crontab from keyboard, then a /tmp launch within 5 minutes | Both hosts, 0 false alarms | Admin scripts that pipe crontabs |
| [D9](D09.kql) | /tmp program accepting inbound connections | The relay on port 1234, 0 false alarms | None expected |
| [D10](D10.kql) | Shell history emptied | Both wipes, 0 false alarms | Pair with FIM for existing files |

## D1 · Flowise process starts a shell (parent matched by PID)

File: [`D01.kql`](D01.kql)

```kql
let flowise = LarkfieldSysmonProcess_CL
| where EventID == 1 and CommandLine == "node /usr/bin/flowise start"
| distinct Computer, FlowisePid = ProcessId;
LarkfieldSysmonProcess_CL
| where EventID == 1 and Image has_any ("/sh","/dash","/bash","python","perl","/nc","node")
| join kind=inner flowise on Computer, $left.ParentProcessId == $right.FlowisePid
| project OriginalTime, Computer, User, ProcessId, ParentProcessId, ParentImage, CommandLine
```

## D2 · Reset-token takeover chain

File: [`D02.kql`](D02.kql)

```kql
let n = LarkfieldSyslog_CL
| where SyslogMessage startswith "nginx:"
| parse SyslogMessage with "nginx: " ip " " * "\"" method " " path " " * "\" " status:int " " *
| extend step = case(path has "forgot-password" and status == 201, "forgot",
                     path has "reset-password" and status == 201, "reset",
                     path has "auth/login" and status == 200, "login", "")
| where isnotempty(step);
n | where step == "forgot" | project ip, t0 = OriginalTime
| join kind=inner (n | where step == "reset" | project ip, t1 = OriginalTime) on ip | where t1 between (t0 .. t0 + 5s)
| join kind=inner (n | where step == "login" | project ip, t2 = OriginalTime) on ip | where t2 between (t1 .. t1 + 5s)
| summarize Cycles = dcount(t0), First = min(t0), Last = max(t0) by ip
```

## D3 · Program run from /tmp, /var/tmp or /dev/shm

File: [`D03.kql`](D03.kql)

```kql
LarkfieldSysmonProcess_CL
| where EventID == 1
| where Image startswith "/tmp/" or Image startswith "/var/tmp/" or Image startswith "/dev/shm/"
| project OriginalTime, Computer, User, ProcessId, ParentProcessId, Image, CommandLine
```

## D4 · Regular beacon to one outside address

File: [`D04.kql`](D04.kql)

```kql
LarkfieldSysmonNetwork_CL
| where Initiated == "true" and not(ipv4_is_private(DestinationIp))
| where DestinationIp !startswith "169.254." and DestinationIp !startswith "127." and DestinationIp !has ":"
| order by Computer, ProcessId, DestinationIp, OriginalTime asc
| extend gap = iff(prev(Computer) == Computer and prev(ProcessId) == ProcessId and prev(DestinationIp) == DestinationIp,
                   datetime_diff('millisecond', OriginalTime, prev(OriginalTime)) / 1000.0, real(null))
| where isnull(gap) or gap >= 1
| summarize Conns = count(), P10 = percentile(gap, 10), P50 = percentile(gap, 50), P90 = percentile(gap, 90)
    by Computer, ProcessId, Image, DestinationIp, DestinationPort = tostring(DestinationPort), Hour = bin(OriginalTime, 1h)
| where Conns >= 30 and (P90 - P10) / P50 < 0.6
```

## D5 · sudo to root running an interpreter

File: [`D05.kql`](D05.kql)

```kql
LarkfieldSyslog_CL
| where ProcessName =~ "sudo" and SyslogMessage has "COMMAND="
| extend Who = extract(@"^\s*(\S+) :", 1, SyslogMessage), Cmd = extract(@"COMMAND=(.*)$", 1, SyslogMessage),
         Denied = SyslogMessage has "not allowed"
| where Cmd matches regex @"^/usr/bin/(node|python3?|perl|ruby|php)\b"
| project OriginalTime, Computer, Who, Denied, Cmd
```

## D6 · Storage account key used from a public address

File: [`D06.kql`](D06.kql)

```kql
LarkfieldStorageBlob_CL
| where AuthenticationType == "AccountKey"
| extend Caller = tostring(split(CallerIpAddress, ":")[0])
| where not(ipv4_is_private(Caller))
| summarize Requests = count(), First = min(OriginalTime), Last = max(OriginalTime), Ops = make_set(OperationName)
    by Caller, UserAgentHeader, AccountName
```

## D7 · Database login from a new remote source

File: [`D07.kql`](D07.kql)

```kql
let recv = LarkfieldPostgres_CL | where RawData has "connection received"
| extend client = extract(@"host=(\S+)", 1, RawData) | project Pid, client;
let auth = LarkfieldPostgres_CL | where RawData has "connection authenticated"
| extend role = extract('identity="([^"]+)"', 1, RawData), hba = extract(@"pg_hba\.conf:(\d+)", 1, RawData)
| project OriginalTime, role, hba, Pid
| join kind=leftouter recv on Pid
| where isnotempty(client) and client !in ("[local]", "127.0.0.1", "::1");
auth | join kind=leftouter (auth | summarize FirstSeen = min(OriginalTime) by role, hba) on role, hba
| where FirstSeen > ago(3d) and OriginalTime < FirstSeen + 1h   // replay used: FirstSeen > start + 3d
```

## D8 · crontab from keyboard, then a /tmp launch within 5 minutes

File: [`D08.kql`](D08.kql)

```kql
let ct = LarkfieldSysmonProcess_CL | where EventID == 1 and CommandLine == "crontab -" and User != "root"
| project Computer, User, tCron = OriginalTime;
LarkfieldSysmonProcess_CL
| where EventID == 1 and (CommandLine startswith "nohup /tmp/" or Image startswith "/tmp/")
| project Computer, User, tRun = OriginalTime, Run = CommandLine
| join kind=inner ct on Computer, User | where tRun between (tCron .. tCron + 5m)
```

## D9 · /tmp program accepting inbound connections

File: [`D09.kql`](D09.kql)

```kql
LarkfieldSysmonNetwork_CL
| where Initiated == "false" and tostring(SourcePort) != "0"
| where Image startswith "/tmp/" or Image startswith "/var/tmp/" or Image startswith "/dev/shm/"
| summarize Accepts = count(), First = min(OriginalTime), Peers = make_set(SourceIp)
    by Computer, ProcessId, Image, LocalPort = tostring(DestinationPort)
```

## D10 · Shell history emptied

File: [`D10.kql`](D10.kql)

```kql
LarkfieldSysmonProcess_CL
| where EventID == 1
| where CommandLine in ("cat /dev/null", "history -c") or CommandLine has_all ("truncate", "history")
     or CommandLine has_all ("/dev/null", "bash_history")
| project OriginalTime, Computer, User, ProcessId, ParentImage, CommandLine
```
