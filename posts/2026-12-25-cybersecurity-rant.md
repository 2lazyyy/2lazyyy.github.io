---
title: "The state of cyber and why what everyone tells you is dogshit"
date: 2026-08-17
tags: [Cybersecurity, offsec, security, red team, offensive, rant]
---

Hi. Today I wanna talk about the current state of cybersecurity and how things i teached vs how they really are and what are the use cases for them as well as other things.

First of all, I want to address the definition of *hacking* and how it's a word used loosely that has tons of meanings. When the avrage person think of a hack they think about breaching syste, organizations, phishing campaigns that steal data and much more. But there is a lot more then what meets the eye.

A hacker can be a APT group that operates for s specific government to look into applications such as IOS, Android, Windows and much more software that would benefit them to spy on people and gather intelligence, infiltrate other system owned by rivalry governments, manipulate elections and much more. Those groups are real and the things i just named are real, and such exploits go for hundreds of thousands of dollars to millions of dollars. A good book about this is *This is how they tell me the world ends* by journalist *Nicole Perlroth*

Hackers could also mean Red teams that operate by law to hack an organization, and the "hacking" part means stealing sensitive user data or gaining access to a whole network to deploy ransomware on. 

A hacker can also be something like a botnet owner or malware programmer that either rents access to thousands and thousands of computers or sells/rents his malware kit to other APTs/hacking groups.

Okay now that out of the way I want to talk about how things are tought in the hacking space VS how they really are and why I don't agree with a lot of stuff in the cyberspace community.

When i started off in offsec like any gullable kid i bought a course and followed it which covered wi-fi attacks, web, scripting and so much more that i couldn't fully understand and keep up with, so i just kinda wasted my time. And how "hacking" is tought now is basically just going on hackthebox and doing some easy linux and windows machines getting some certs and you're good to go, NO!!!!!!!!!!!! While yes I do believe CTFs and platforms like hackthebox are good, hell even they tought me some new things and they are excellent platforms into gaining surface-level insight. But most of the hacking is done on a much more higher levels.

The active directory labs you did on hackthebox or tryhackme don't cover it all, they don't have analysts constantly watching you're every move on the network, they don't have advanced EDRs and one-time password protections in place and they deffinetly don't teach you how to use assembly to craft a payload >150kb that enough to fit in a file, reach the internet and download the real deal that gains access to your computer through using vulnerable windows drivers not yet flagged by microsoft but reported for over 2 years to disable your antivirus and set persistence to your machine to the registry (I might just be larping but i didn't get to deep into malware analysis or development, working on that tho) and that's just the inital access part, you still have to keep up with the most recent phishing social engineering techniques and bypass real organization protections like I just talked about. And that's just what's on the inside.

There are, I believe, 3 main methods of gaining access to a system. And both have their different use cases.

1. Social engineer yourself into a organization and once you're on the inside go from there.
2. Findinging vulnerable servers, systems, etc. And get in that way.
4. Actually map out the technology used by the application and look in the code of those application for a 0day.

Let's talk about the first one. The first option is more appealing to companies or something around those sorts. Usually done by analyzing job postings, seeing what kind of tech they use, searching for people working at that company, and just hitting your head on the wall till something clicks and you're in. That's great, but if you're a coordinated state APT targeting government systems, or just a independent hacking group (soemthing like ShinyHunters) targeting organizatons opf whom people are not really having their names shared on the internet , it's much harder. Which renders this method less effective then 2 or 3.

Number 2 refers to gathering intel on a organization, company or whatever and pinpointing what services are vulnerable. And this is how they teach you:

find vulnerable server -> use exploit within metasploit -> boom you're a hacker and you hacked the system

Only if it we're like that your data wouldn't be as safe anymore.

And this is more effective against big targets like the FBI or other secretive organizations. Just look at the 2026 FBI hack:

"The 2026 FBI data breach was a cyberattack on the Federal Bureau of Investigation's recruitment portal, FBIJobs.gov, in September 2026, in which the extortion group ShinyHunters claimed to have stolen personal data on nearly all current and former FBI employees and job applicants.[1][2] The FBI designated the matter a cybersecurity incident on September 22, 2026,[3] and later attributed the intrusion to a contractor's failure to apply a security patch to an Oracle PeopleSoft system; the contractor, reported to be employed by Accenture, was removed.[4] Current and former officials described the breach as one of the most serious compromises of bureau data in years, citing counterintelligence risks to agents and their families.[5] By mid-October 2026, authorities in the Netherlands, Jordan, and the United States had arrested or detained three people in connection with the investigation"

This group (That I mentioned earlier) used methods 2 or even probably 3 to hack the FBI , and I don't think they used some kind of obselete exploit from 7 years ago.

For this method to be effective, you need to understand looking at the published vulnerability and assigned CVE and be able not only to reverse engineer the vulnerability and understand how it fully works to exploit it, but also be able to construct a exploit yourself. I cross paths where I found many vulnerable services that I just gave up on cause there was a critical CVE assigned code executions and the software responsible for it ws open-source but well i didn't even have skills looking at the code, even construct a exploit myself. And going out empty handed becaquse I just couldn't find any public exploit available. And this is what they don't teach and you just have to learn on your own.

Number 3 is a lot similar to number 2, But instead of mapping out the technologies and determinating what software is vulnerable to exploit and gain initial access, you get the technologies you mapped out for an organization and you look for the 0days yourself and write the exploit youself to gain access to the organization. This takes immense skill in multiple subject areas and this is usually done not by one man but a team or a cybersec company specializing in this kinda stuff.

And almost NOTHING out of what I just mentioned is really taught, you just have to find it yourself and specialize in what YOU want, and that's what bothers me in the current age of cyber, yes CTFs and vulnerable machines are fun and I even use them to gain more practice in reverse engineering, Binary exploitation and secure code review, But once you're done building that confidence you will have to go into the real world, where nothing of what you was taught applies and you would just basically have to build everything from the ground up again.

Thank you for listening, See ya!