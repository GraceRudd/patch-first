# Client brief: patch what attackers actually use

*One page for business owners and IT leads. The technical detail is in [../reports/findings.md](../reports/findings.md).*

## The problem
Vulnerability scanners report everything they find, often hundreds of issues per server. Most teams sort that list by severity score and try to fix every "High" and "Critical". That rule sounds safe, but it creates far more work than any small team can finish, and it still misses some of the vulnerabilities attackers really use.

## What we found
We tested ways of ordering the work against every vulnerability published in 2025, checking which ones criminals went on to exploit.

- **"Fix all Highs and Criticals"** meant fixing 38% of everything and still missed about 1 in 5 of the vulnerabilities attackers used.
- **Ranking by likelihood of attack** gave the same protection after fixing about 10%, roughly a quarter of the work.
- **The order matters most when time is short.** With time to fix only 1 in 20 issues, the ranking caught two-thirds of the dangerous ones. Sorting by severity caught one-third.

Only a small fraction of vulnerabilities, well under 1 in 100, are ever used in real attacks. The job is finding those few.

## Location matters too
The same flaw is far more urgent on a server that:
- **can be reached from the internet,**
- **runs with administrator rights**, or
- **can reach sensitive data** such as customer or patient records.

When all three line up with a flaw attackers are likely to use, security teams call it a **toxic combination**. Fix those first.

## Our recommendation
1. **Fix anything already being exploited, within days.** The US government's CISA publishes this list, and the tool flags these as **Patch now**.
2. **Then fix toxic combinations**, also flagged **Patch now**.
3. **Then work down the Patch soon list.** These are flaws that look like the ones attackers favor.
4. **Handle Routine items in normal maintenance.**
5. **Reduce exposure where you can.** Taking a server off the internet, or removing admin rights it doesn't need, lowers the risk of *every* flaw on it at once.

## Limits to keep in mind
- The ranking is based on *known* attacks. A low score means "not likely to be targeted soon", not "safe forever".
- The tool doesn't replace your scanner, your patching process or professional advice. It helps decide the order of the work.
- Please don't upload real scan results to any public tool, including this one, because they show what is vulnerable.
