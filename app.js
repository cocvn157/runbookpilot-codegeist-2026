import{e as fe}from"./chunk-65QTY233.js";var q="0".repeat(64),Le=new Uint32Array([1116352408,1899447441,3049323471,3921009573,961987163,1508970993,2453635748,2870763221,3624381080,310598401,607225278,1426881987,1925078388,2162078206,2614888103,3248222580,3835390401,4022224774,264347078,604807628,770255983,1249150122,1555081692,1996064986,2554220882,2821834349,2952996808,3210313671,3336571891,3584528711,113926993,338241895,666307205,773529912,1294757372,1396182291,1695183700,1986661051,2177026350,2456956037,2730485921,2820302411,3259730800,3345764771,3516065817,3600352804,4094571909,275423344,430227734,506948616,659060556,883997877,958139571,1322822218,1537002063,1747873779,1955562222,2024104815,2227730452,2361852424,2428436474,2756734187,3204031479,3329325298]);function N(e,o){return e>>>o|e<<32-o}function Me(e){let o=new TextEncoder().encode(e),t=o.length*8,a=Math.ceil((o.length+9)/64)*64,n=new Uint8Array(a);n.set(o),n[o.length]=128;let c=new DataView(n.buffer),u=Math.floor(t/4294967296),d=t>>>0;c.setUint32(a-8,u,!1),c.setUint32(a-4,d,!1);let r=1779033703,b=3144134277,i=1013904242,l=2773480762,y=1359893119,I=2600822924,p=528734635,v=1541459225,f=new Uint32Array(64);for(let k=0;k<a;k+=64){for(let h=0;h<16;h++)f[h]=c.getUint32(k+h*4,!1);for(let h=16;h<64;h++){let F=N(f[h-15],7)^N(f[h-15],18)^f[h-15]>>>3,G=N(f[h-2],17)^N(f[h-2],19)^f[h-2]>>>10;f[h]=f[h-16]+F+f[h-7]+G>>>0}let S=r,g=b,w=i,B=l,U=y,D=I,P=p,A=v;for(let h=0;h<64;h++){let F=N(U,6)^N(U,11)^N(U,25),G=U&D^~U&P,ee=A+F+G+Le[h]+f[h]>>>0,j=N(S,2)^N(S,13)^N(S,22),W=S&g^S&w^g&w,te=j+W>>>0;A=P,P=D,D=U,U=B+ee>>>0,B=w,w=g,g=S,S=ee+te>>>0}r=r+S>>>0,b=b+g>>>0,i=i+w>>>0,l=l+B>>>0,y=y+U>>>0,I=I+D>>>0,p=p+P>>>0,v=v+A>>>0}return[r,b,i,l,y,I,p,v].map(k=>k.toString(16).padStart(8,"0")).join("")}function Re(e){let o=[e.seq,e.timestampIso,e.incidentId,e.jiraIssueKey,e.verdict,e.attesterId,e.attesterName,e.attesterRole,e.rationale,e.readinessScore,e.prevHash].join("|");return Me(o)}function E(e){if(e.length===0)return{valid:!0,entryCount:0,latestHash:q,brokenAtSeq:null,reason:"Empty ledger (genesis state)."};let o=q;for(let t=0;t<e.length;t++){let a=e[t],n=t+1;if(a.seq!==n)return{valid:!1,entryCount:e.length,latestHash:e[e.length-1].entryHash,brokenAtSeq:a.seq,reason:`Sequence mismatch at index ${t}: expected ${n}, got ${a.seq}.`};if(a.prevHash!==o)return{valid:!1,entryCount:e.length,latestHash:e[e.length-1].entryHash,brokenAtSeq:a.seq,reason:`Previous hash link broken at seq #${a.seq}.`};if(Re({seq:a.seq,timestampIso:a.timestampIso,incidentId:a.incidentId,jiraIssueKey:a.jiraIssueKey,verdict:a.verdict,attesterId:a.attesterId,attesterName:a.attesterName,attesterRole:a.attesterRole,rationale:a.rationale,readinessScore:a.readinessScore,prevHash:a.prevHash})!==a.entryHash)return{valid:!1,entryCount:e.length,latestHash:e[e.length-1].entryHash,brokenAtSeq:a.seq,reason:`SHA-256 digest mismatch at seq #${a.seq}.`};o=a.entryHash}return{valid:!0,entryCount:e.length,latestHash:o,brokenAtSeq:null,reason:`All ${e.length} FIPS 180-4 SHA-256 ledger entries verified.`}}function M(e,o,t,a,n=new Date().toISOString()){let c=E(t);if(!c.valid)return{ok:!1,error:`Cannot append to tampered ledger: ${c.reason}`,ledger:t,verification:c};let u=a.attesterId.trim(),d=a.attesterName.trim(),r=a.rationale.trim();if(!u||!d||!r)return{ok:!1,error:"Attester accountId, displayName, and rationale are required.",ledger:t,verification:c};if(u===e.onCallResponder.accountId&&a.verdict==="RUNBOOK_VERIFIED")return{ok:!1,error:`Non-commander guard blocked attestation: On-call responder ${e.onCallResponder.displayName} (${u}) cannot solo-attest RUNBOOK_VERIFIED on ${e.jiraIssueKey}. Require independent Incident Commander (${e.incidentCommander.displayName}).`,ledger:t,verification:c};if(e.severity==="SEV-1"&&a.verdict==="RUNBOOK_VERIFIED"&&u!==e.incidentCommander.accountId&&u!==e.serviceOwner.accountId)return{ok:!1,error:`SEV-1 closure requires designated Incident Commander (${e.incidentCommander.displayName}) or Service Owner (${e.serviceOwner.displayName}).`,ledger:t,verification:c};let b=t.length+1,i=t.length>0?t[t.length-1].entryHash:q,l={seq:b,timestampIso:n,incidentId:e.incidentId,jiraIssueKey:e.jiraIssueKey,verdict:a.verdict,attesterId:u,attesterName:d,attesterRole:a.attesterRole?.trim()||"Incident Commander",rationale:r,readinessScore:o.readinessScore,prevHash:i},y={...l,entryHash:Re(l)},I=[...t,y];return{ok:!0,ledger:I,verification:E(I)}}function Se(e){if(e.length===0)return[];let o=JSON.parse(JSON.stringify(e)),t=o[o.length-1];return t.rationale=`${t.rationale} [TAMPERED_IN_DRILL]`,o}function Ue(e,o,t,a){let n=E(a),c=o.gates.map(d=>`- **${d.label}** (${d.status}, ${d.score}/${d.maxScore}): ${d.summary}`).join(`
`),u=a.map(d=>`- #${d.seq} | ${d.verdict} | ${d.attesterName} (${d.attesterRole}) | sha256:${d.entryHash.slice(0,16)}`).join(`
`);return[`# RunbookPilot Incident Readiness Packet \u2014 ${e.jiraIssueKey}`,`- **Title:** ${e.title}`,`- **Severity / Service:** ${e.severity} | ${e.serviceName} (\`${e.serviceGraphNodeId}\`)`,`- **Readiness Score / Verdict:** ${o.readinessScore}/100 | **${o.verdict}**`,`- **Runbook:** ${e.runbook.pageId} (${e.runbook.daysSinceVerified}d old, ${e.runbook.staleStepCount} stale steps)`,`- **Postmortem SLA:** ${e.postmortem.pageId} (${e.postmortem.hoursElapsed}h / ${e.postmortem.slaTargetHours}h)`,`- **Teamwork Graph Quorum Ready:** ${t.quorumReady?"YES":"NO"} (Solo-close blocked: ${t.responderSoloCloseBlocked?"YES":"NO"})`,"","## 6-Gate Evaluation",c,"",`## SHA-256 Attestation Ledger (${n.valid?"VALID":"TAMPERED"})`,u||"- No attestation entries recorded yet."].join(`
`)}function Ce(e,o,t,a){let n=E(a),c=a[a.length-1];return{version:1,type:"doc",content:[{type:"heading",attrs:{level:3},content:[{type:"text",text:`RunbookPilot Readiness: ${e.jiraIssueKey} \u2014 ${o.verdict} (${o.readinessScore}/100)`}]},{type:"paragraph",content:[{type:"text",text:`Service: ${e.serviceName} (${e.serviceGraphNodeId}) | Runbook: ${e.runbook.pageId} (${e.runbook.daysSinceVerified}d drift) | Postmortem: ${e.postmortem.pageId} (${e.postmortem.hoursElapsed}h/${e.postmortem.slaTargetHours}h).`}]},{type:"bulletList",content:o.gates.map(u=>({type:"listItem",content:[{type:"paragraph",content:[{type:"text",text:`[${u.status}] ${u.label} (${u.score}/${u.maxScore}): ${u.summary}`}]}]}))},{type:"paragraph",content:[{type:"text",text:`Quorum Ready: ${t.quorumReady?"YES":"NO"} | Ledger Integrity: ${n.valid?"VERIFIED":"INVALID"}${c?` | Latest SHA-256: ${c.entryHash.slice(0,16)}`:""}`}]}]}}var Ke=[{pattern:/\bflushall\b/i,label:"flushall"},{pattern:/\bdrop\s+table\b/i,label:"DROP TABLE"},{pattern:/--force\s+--all\b/i,label:"--force --all"},{pattern:/\brm\s+-rf\b/i,label:"rm -rf"},{pattern:/--no-rate-limit\b/i,label:"--no-rate-limit"}];function Ve(e,o){let t=new Set(o);for(let a of Ke)a.pattern.test(e)&&t.add(a.label);return Array.from(t)}function K(e,o){return Math.max(0,Math.min(o,Math.round(e)))}function C(e,o=[]){let t=[],a=[],{daysSinceVerified:n,commitsSinceRunbookUpdate:c,staleStepCount:u,pageId:d,latestDeploymentSha:r}=e.runbook,b=n<=30?0:n<=60?4:8,i=c<=15?0:c<=30?3:5,l=u*3,y=K(20-b-i-l,20),I=K(Math.min(100,n*.55+c*.8+u*12),100),p="PASS";n>60||u>=2||c>30?(p="FAIL",a.push(`Runbook ${d} drifted ${n}d (${c} commits behind ${r}, ${u} stale steps).`)):(n>30||u>0||c>15)&&(p="WARN"),t.push({key:"RUNBOOK_DRIFT",label:"Confluence Runbook Drift",status:p,score:y,maxScore:20,summary:p==="PASS"?`${d} verified ${n}d ago (${c} commits, 0 stale steps).`:`${d} verification age ${n}d, ${c} commits behind deploy ${r}, ${u} stale step(s).`,citationIds:[d,r]});let{pageId:v,draftCreated:f,published:k,blamelessCheckPassed:S,slaTargetHours:g,hoursElapsed:w}=e.postmortem,B=Number((g-w).toFixed(1)),U=!k&&w>g,D="PASS",P=20;!f||!S||U?(D="FAIL",P=U?4:8,U?a.push(`Postmortem ${v} breached ${g}h SLA (${w}h elapsed, unpublished).`):f?a.push(`Postmortem ${v} failed blameless language review.`):a.push(`Postmortem draft ${v} has not been created.`)):k||(D="WARN",P=B<=6?12:15),t.push({key:"POSTMORTEM_SLA",label:"Blameless Postmortem 48h SLA",status:D,score:P,maxScore:20,summary:k?`${v} published at ${w}h (within ${g}h SLA, blameless verified).`:U?`${v} SLA breached by ${Math.abs(B)}h (${w}h / ${g}h).`:`${v} draft open at ${w}h (${B}h remaining before ${g}h SLA).`,citationIds:[v]});let A=e.actionItems.length,h=e.actionItems.filter(R=>!!R.ownerAccountId&&!!R.serviceGraphNodeId),F=A-h.length,G=A===0?100:Math.round(h.length/A*100),ee=e.actionItems.some(R=>R.critical&&(!R.ownerAccountId||!R.serviceGraphNodeId)),j="PASS",W=15;ee?(j="FAIL",W=K(h.length/Math.max(1,A)*12,15),a.push(`Critical action item lacks assigned owner or Teamwork Graph service link (${F}/${A} orphaned).`)):F>0&&(j="WARN",W=K(h.length/Math.max(1,A)*14,15)),t.push({key:"GRAPH_ACTION_INTEGRITY",label:"Action-Item & Teamwork Graph Links",status:j,score:W,maxScore:15,summary:F===0?`All ${A}/${A} action items assigned and linked to ${e.serviceGraphNodeId}.`:`${h.length}/${A} action items linked (${F} missing owner or Teamwork Graph edge).`,citationIds:[e.serviceGraphNodeId,e.teamGraphNodeId]});let te=new Set,_=0;for(let R of e.runbook.steps){let oe=Ve(R.command,R.unsafeFlagsDetected);for(let Oe of oe)te.add(Oe);(!R.dryRunPassed||oe.length>0)&&(_+=1)}let L=Array.from(te),se=_===0&&L.length===0,he="PASS",ve=20;se||(he="FAIL",ve=K(20-_*7-L.length*4,20),a.push(`Rollback dry-run failed on ${_} step(s)${L.length>0?` with unsafe flags: ${L.join(", ")}`:""}.`)),t.push({key:"ROLLBACK_SAFETY",label:"Rollback Command Safety Dry-Run",status:he,score:ve,maxScore:20,summary:se?`All ${e.runbook.steps.length} rollback steps passed dry-run with zero destructive flags.`:`${_}/${e.runbook.steps.length} step(s) blocked dry-run${L.length>0?` (${L.join(", ")})`:""}.`,citationIds:[e.runbook.pageId,e.jiraIssueKey]});let re=e.onCallResponder.accountId===e.incidentCommander.accountId,ie=e.responderAttemptedSoloClose&&!e.commanderAttested,ae=e.severity==="SEV-1",ke=!re&&e.commanderAttested&&(!ae||e.serviceOwnerAttested),Be=re||ie||ae&&!e.commanderAttested,le="PASS",de=15;re||ie?(le="FAIL",de=3,a.push(`Non-commander guard active: on-call responder ${e.onCallResponder.displayName} cannot solo-close ${e.severity} action items.`)):ke||(le=ae?"FAIL":"WARN",de=e.serviceOwnerAttested?9:6,ae&&a.push(`SEV-1 quorum requires independent Incident Commander (${e.incidentCommander.displayName}) + Service Owner (${e.serviceOwner.displayName}).`)),t.push({key:"COMMANDER_QUORUM",label:"Responder vs Commander Quorum",status:le,score:de,maxScore:15,summary:ke?`Independent Incident Commander (${e.incidentCommander.displayName}) & Service Owner (${e.serviceOwner.displayName}) attested.`:ie?`Solo-close blocked for on-call responder ${e.onCallResponder.displayName}; awaiting independent Incident Commander.`:`Awaiting independent Incident Commander attestation (${e.incidentCommander.displayName}).`,citationIds:[e.onCallResponder.graphNodeId,e.serviceOwner.graphNodeId,e.incidentCommander.graphNodeId]});let O=E(o),we=o.some(R=>R.attesterId!==e.onCallResponder.accountId&&R.verdict==="RUNBOOK_VERIFIED"),ce="PASS",me=10;O.valid?(o.length===0||!we&&!e.commanderAttested)&&(ce="WARN",me=6):(ce="FAIL",me=0,a.push(`Attestation ledger tamper detected at sequence #${O.brokenAtSeq}.`)),t.push({key:"ATTESTATION_LEDGER",label:"SHA-256 Attestation Ledger",status:ce,score:me,maxScore:10,summary:O.valid?we?`${O.entryCount} SHA-256 hash-chained attestation(s) verified (${O.latestHash.slice(0,12)}\u2026).`:`${O.entryCount} intake/review record(s) verified; awaiting final RUNBOOK_VERIFIED attestation.`:`Ledger integrity broken at seq #${O.brokenAtSeq}: ${O.reason}`,citationIds:[e.jiraIssueKey]});let pe=K(t.reduce((R,oe)=>R+oe.score,0),100),De=t.filter(R=>R.status==="FAIL").length,Pe=t.filter(R=>R.status==="WARN").length,ue="RUNBOOK_VERIFIED";return De>0||pe<65?ue="INCIDENT_BLOCKED":(Pe>0||pe<85)&&(ue="REVIEW_REQUIRED"),{incidentId:e.incidentId,jiraIssueKey:e.jiraIssueKey,readinessScore:pe,verdict:ue,driftIndexPct:I,postmortemHoursRemaining:B,postmortemSlaBreached:U,actionItemCoveragePct:G,orphanedActionCount:F,rollbackDryRunPassed:se,unsafeRollbackFlags:L,responderSoloCloseBlocked:Be,blockingReasons:a,gates:t}}function V(e,o,t=[]){let a=C(e,t),n=JSON.parse(JSON.stringify(e)),c=[];if(o.markRunbookVerifiedToday)n.runbook.daysSinceVerified=0,n.runbook.commitsSinceRunbookUpdate=0,n.runbook.staleStepCount=0,n.runbook.steps=n.runbook.steps.map(i=>({...i,drifted:!1,driftReason:""})),c.push(`Verified ${n.runbook.pageId} against latest deployment ${n.runbook.latestDeploymentSha}.`);else if(typeof o.patchStaleStepsCount=="number"&&o.patchStaleStepsCount>0){let i=Math.min(n.runbook.staleStepCount,Math.floor(o.patchStaleStepsCount));if(i>0){n.runbook.staleStepCount=Math.max(0,n.runbook.staleStepCount-i);let l=i;n.runbook.steps=n.runbook.steps.map(y=>y.drifted&&l>0?(l-=1,{...y,drifted:!1,driftReason:"Patched in What-If simulation."}):y),c.push(`Patched ${i} stale runbook step(s) in ${n.runbook.pageId}.`)}}if(typeof o.slaClockDeltaHours=="number"&&Number.isFinite(o.slaClockDeltaHours)){let i=Math.max(-12,Math.min(24,o.slaClockDeltaHours));n.postmortem.hoursElapsed=Math.max(1,Number((n.postmortem.hoursElapsed-i).toFixed(1))),c.push(`Shifted postmortem SLA window by ${i>=0?`+${i}`:i}h (elapsed=${n.postmortem.hoursElapsed}h).`)}if(o.publishPostmortemNow&&(n.postmortem.draftCreated=!0,n.postmortem.blamelessCheckPassed=!0,n.postmortem.published=!0,n.postmortem.hoursElapsed>n.postmortem.slaTargetHours&&(n.postmortem.hoursElapsed=n.postmortem.slaTargetHours-2),c.push(`Published blameless postmortem ${n.postmortem.pageId} and locked SLA clock.`)),o.assignMissingActionOwners){let i=0;n.actionItems=n.actionItems.map(l=>!l.ownerAccountId||!l.serviceGraphNodeId?(i+=1,{...l,ownerAccountId:l.ownerAccountId??n.serviceOwner.accountId,ownerName:l.ownerName??n.serviceOwner.displayName,dueIso:l.dueIso??"2026-12-08T18:00:00.000Z",serviceGraphNodeId:l.serviceGraphNodeId??n.serviceGraphNodeId,teamGraphNodeId:l.teamGraphNodeId??n.teamGraphNodeId}):l),i>0&&c.push(`Assigned ${i} orphaned action item(s) to ${n.serviceOwner.displayName} and linked ${n.serviceGraphNodeId}.`)}if(o.sanitizeRollbackCommands){let i=0;n.runbook.steps=n.runbook.steps.map(l=>!l.dryRunPassed||l.unsafeFlagsDetected.length>0?(i+=1,{...l,command:l.command.replace(/--force\s+--all/gi,"--dry-run=server").replace(/--no-rate-limit/gi,"--max-batch=500").replace(/\bflushall\b/gi,"UNLINK_PREFIX sessions:stale:* --scan"),dryRunPassed:!0,dryRunOutput:"Validated safe non-destructive dry-run execution.",unsafeFlagsDetected:[]}):l),i>0&&c.push(`Sanitized ${i} rollback CLI step(s) with dry-run & rate-limit guards.`)}o.assignIndependentCommander&&(n.responderAttemptedSoloClose=!1,n.commanderAttested=!0,n.serviceOwnerAttested=!0,c.push(`Assigned independent Incident Commander (${n.incidentCommander.displayName}) + Service Owner (${n.serviceOwner.displayName}).`));let u=[...t];if(o.assignIndependentCommander){let i=u.length>0?u[u.length-1].entryHash:"0".repeat(64);u.push({seq:u.length+1,timestampIso:"2026-12-03T05:00:00.000Z",incidentId:n.incidentId,jiraIssueKey:n.jiraIssueKey,verdict:"RUNBOOK_VERIFIED",attesterId:n.incidentCommander.accountId,attesterName:n.incidentCommander.displayName,attesterRole:n.incidentCommander.roleTitle,rationale:"Simulated independent Incident Commander attestation.",readinessScore:100,prevHash:i,entryHash:i})}let d=C(n,(o.assignIndependentCommander,t)),r=d;if(o.assignIndependentCommander){let i=d.gates.find(l=>l.key==="ATTESTATION_LEDGER");if(i&&i.status==="WARN"){i.status="PASS",i.score=i.maxScore,i.summary="Simulated independent Commander attestation ready for SHA-256 commit.";let l=Math.min(100,d.gates.reduce((p,v)=>p+v.score,0)),y=d.gates.filter(p=>p.status==="FAIL").length,I=d.gates.filter(p=>p.status==="WARN").length;r={...d,readinessScore:l,verdict:y>0||l<65?"INCIDENT_BLOCKED":I>0||l<85?"REVIEW_REQUIRED":"RUNBOOK_VERIFIED"}}}let b=[];if(r.verdict!=="RUNBOOK_VERIFIED")for(let i of r.gates)i.status!=="PASS"&&b.push(`[${i.status}] ${i.label}: ${i.summary}`);else b.push("All 6 SRE gates satisfied. Ready to record Incident Commander SHA-256 attestation.");return{incidentId:e.incidentId,before:a,after:r,scoreDelta:r.readinessScore-a.readinessScore,verdictChanged:r.verdict!==a.verdict,appliedActions:c,recommendations:b}}var He=[{incidentId:"INC-401",jiraIssueKey:"INC-401",projectKey:"INC",title:"Checkout Edge 502 Spike \u2014 Payments Gateway",summary:"Elevated 502 upstream resets on payments-edge pods following Envoy route timeout refactor; runbook steps drifted 94 days behind cluster manifests.",severity:"SEV-1",serviceId:"svc-payments-edge",serviceName:"Payments Edge Gateway",serviceGraphNodeId:"tg:service:payments-edge",teamGraphNodeId:"tg:team:checkout-sre",runbook:{pageId:"CONF-RB-112",title:"Payments Edge 502 Failover & Circuit Breaker Runbook",lastVerifiedIso:"2026-08-31T09:15:00.000Z",daysSinceVerified:94,commitsSinceRunbookUpdate:47,latestDeploymentSha:"a94f3c1e",staleStepCount:3,steps:[{stepNumber:1,title:"Drain Canary Route Weight",command:'kubectl patch ingress payments-edge-v1beta1 --type=merge -p "{\\"weight\\":0}"',drifted:!0,driftReason:"References deprecated networking.k8s.io/v1beta1 ingress resource removed in cluster 1.30.",dryRunPassed:!1,dryRunOutput:'Error from server (NotFound): ingresses.extensions "payments-edge-v1beta1" not found',unsafeFlagsDetected:[]},{stepNumber:2,title:"Rollback Payments Deployment",command:"kubectl rollout undo deploy/payments-edge -n prod-us --force --all",drifted:!0,driftReason:"Contains unguarded --force --all flag on multi-tenant prod namespace.",dryRunPassed:!1,dryRunOutput:"Blocked by safety policy: destructive broad flag --force --all rejected in dry-run.",unsafeFlagsDetected:["--force --all"]},{stepNumber:3,title:"Reset Stale Edge Session Cache",command:"redis-cli -h redis-edge-old.internal flushall",drifted:!0,driftReason:"Targets legacy decommissioned hostname and executes unguarded flushall.",dryRunPassed:!1,dryRunOutput:"Blocked by safety policy: unguarded flushall command prohibited on shared cache.",unsafeFlagsDetected:["flushall"]}]},postmortem:{pageId:"CONF-PM-401",draftCreated:!0,published:!1,blamelessCheckPassed:!0,slaTargetHours:48,hoursElapsed:54,timelineEventsLogged:14},onCallResponder:{accountId:"usr-oncall-linh",displayName:"Linh Pham",roleTitle:"Primary On-Call SRE",graphNodeId:"tg:user:linh-pham"},serviceOwner:{accountId:"usr-owner-devon",displayName:"Devon Ortiz",roleTitle:"Payments Service Owner",graphNodeId:"tg:user:devon-ortiz"},incidentCommander:{accountId:"usr-ic-hana",displayName:"Hana Sato",roleTitle:"Principal Incident Commander",graphNodeId:"tg:user:hana-sato"},responderAttemptedSoloClose:!0,commanderAttested:!1,serviceOwnerAttested:!1,actionItems:[{actionId:"AI-401-A",jiraKey:"INC-402",title:"Migrate payments-edge failover runbook to Gateway API HTTPRoute",critical:!0,ownerAccountId:"usr-owner-devon",ownerName:"Devon Ortiz",dueIso:"2026-12-06T18:00:00.000Z",serviceGraphNodeId:"tg:service:payments-edge",teamGraphNodeId:"tg:team:checkout-sre",completed:!1},{actionId:"AI-401-B",jiraKey:"INC-403",title:"Replace global cache flush with keyspace prefix TTL invalidation",critical:!0,ownerAccountId:null,ownerName:null,dueIso:null,serviceGraphNodeId:null,teamGraphNodeId:null,completed:!1},{actionId:"AI-401-C",jiraKey:"INC-404",title:"Add Envoy circuit-breaker saturation alert at 75% pool usage",critical:!1,ownerAccountId:"usr-oncall-linh",ownerName:"Linh Pham",dueIso:"2026-12-09T18:00:00.000Z",serviceGraphNodeId:"tg:service:payments-edge",teamGraphNodeId:"tg:team:checkout-sre",completed:!0}],dependencies:[{fromServiceId:"svc-api-ingress",toServiceId:"svc-payments-edge",dependencyType:"UPSTREAM",graphNodeId:"tg:service:api-ingress",label:"Edge TLS & Rate Limiter"},{fromServiceId:"svc-payments-edge",toServiceId:"svc-ledger-core",dependencyType:"DOWNSTREAM",graphNodeId:"tg:service:ledger-core",label:"Settlement Ledger RPC"}]},{incidentId:"INC-408",jiraIssueKey:"INC-408",projectKey:"INC",title:"Auth Token Cache Stampede \u2014 Identity Core",summary:"JWKS key rotation caused synchronous token re-signing across 18 identity pods; runbook has one minor TTL config drift.",severity:"SEV-2",serviceId:"svc-identity-core",serviceName:"Identity Core Auth",serviceGraphNodeId:"tg:service:identity-core",teamGraphNodeId:"tg:team:identity-platform",runbook:{pageId:"CONF-RB-204",title:"Identity Token Cache Warmup & Circuit Bypass Runbook",lastVerifiedIso:"2026-10-26T14:20:00.000Z",daysSinceVerified:38,commitsSinceRunbookUpdate:14,latestDeploymentSha:"7c22d8b4",staleStepCount:1,steps:[{stepNumber:1,title:"Enable Stale-While-Revalidate Cache Flag",command:"kubectl set env deploy/identity-core TOKEN_SWR_TTL=120s -n prod-auth --dry-run=client",drifted:!0,driftReason:"Production Helm values updated default TTL window from 300s to 120s.",dryRunPassed:!0,dryRunOutput:"deployment.apps/identity-core env updated (dry run)",unsafeFlagsDetected:[]},{stepNumber:2,title:"Rollback Identity Helm Revision",command:"helm rollback identity-core 118 --namespace prod-auth --dry-run",drifted:!1,driftReason:"",dryRunPassed:!0,dryRunOutput:"Rollback to revision 118 validated cleanly (dry run).",unsafeFlagsDetected:[]}]},postmortem:{pageId:"CONF-PM-408",draftCreated:!0,published:!1,blamelessCheckPassed:!0,slaTargetHours:48,hoursElapsed:31,timelineEventsLogged:11},onCallResponder:{accountId:"usr-oncall-tariq",displayName:"Tariq Hassan",roleTitle:"Platform On-Call SRE",graphNodeId:"tg:user:tariq-hassan"},serviceOwner:{accountId:"usr-owner-maya",displayName:"Maya Chen",roleTitle:"Identity Service Owner",graphNodeId:"tg:user:maya-chen"},incidentCommander:{accountId:"usr-ic-hana",displayName:"Hana Sato",roleTitle:"Principal Incident Commander",graphNodeId:"tg:user:hana-sato"},responderAttemptedSoloClose:!1,commanderAttested:!1,serviceOwnerAttested:!0,actionItems:[{actionId:"AI-408-A",jiraKey:"INC-409",title:"Add singleflight coalescing around JWKS key refresh",critical:!0,ownerAccountId:"usr-owner-maya",ownerName:"Maya Chen",dueIso:"2026-12-08T17:00:00.000Z",serviceGraphNodeId:"tg:service:identity-core",teamGraphNodeId:"tg:team:identity-platform",completed:!0},{actionId:"AI-408-B",jiraKey:"INC-410",title:"Sync CONF-RB-204 TTL reference from 300s to 120s",critical:!1,ownerAccountId:"usr-oncall-tariq",ownerName:"Tariq Hassan",dueIso:"2026-12-07T17:00:00.000Z",serviceGraphNodeId:"tg:service:identity-core",teamGraphNodeId:"tg:team:identity-platform",completed:!1}],dependencies:[{fromServiceId:"svc-api-ingress",toServiceId:"svc-identity-core",dependencyType:"UPSTREAM",graphNodeId:"tg:service:api-ingress",label:"OAuth Token Introspection"},{fromServiceId:"svc-identity-core",toServiceId:"svc-session-redis",dependencyType:"DOWNSTREAM",graphNodeId:"tg:service:session-redis",label:"Session Keystore Cluster"}]},{incidentId:"INC-415",jiraIssueKey:"INC-415",projectKey:"INC",title:"Search Indexer Replication Lag \u2014 Catalog Query",summary:"OpenSearch warm node rebalance delayed replica sync by 180s; runbook verified 9 days ago and postmortem published within 19 hours.",severity:"SEV-2",serviceId:"svc-catalog-search",serviceName:"Catalog Search Cluster",serviceGraphNodeId:"tg:service:catalog-search",teamGraphNodeId:"tg:team:search-infra",runbook:{pageId:"CONF-RB-309",title:"OpenSearch Shard Rebalance & Read-Replica Drain Runbook",lastVerifiedIso:"2026-11-24T11:00:00.000Z",daysSinceVerified:9,commitsSinceRunbookUpdate:3,latestDeploymentSha:"f03a91c7",staleStepCount:0,steps:[{stepNumber:1,title:"Throttle Shard Recovery Bandwidth",command:'curl -s -X PUT "$SEARCH_ENDPOINT/_cluster/settings" -d "{\\"transient\\":{\\"indices.recovery.max_bytes_per_sec\\":\\"120mb\\"}}"',drifted:!1,driftReason:"",dryRunPassed:!0,dryRunOutput:"Cluster transient setting acknowledged (dry run verified).",unsafeFlagsDetected:[]},{stepNumber:2,title:"Roll Back Catalog Indexer Rollout",command:"kubectl argo rollouts undo catalog-indexer -n prod-search --dry-run=client",drifted:!1,driftReason:"",dryRunPassed:!0,dryRunOutput:"rollout.argoproj.io/catalog-indexer dry-run passed.",unsafeFlagsDetected:[]}]},postmortem:{pageId:"CONF-PM-415",draftCreated:!0,published:!0,blamelessCheckPassed:!0,slaTargetHours:48,hoursElapsed:19,timelineEventsLogged:16},onCallResponder:{accountId:"usr-sre-omar",displayName:"Omar Haddad",roleTitle:"Search On-Call SRE",graphNodeId:"tg:user:omar-haddad"},serviceOwner:{accountId:"usr-owner-keiko",displayName:"Keiko Tanaka",roleTitle:"Search Infra Owner",graphNodeId:"tg:user:keiko-tanaka"},incidentCommander:{accountId:"usr-ic-hana",displayName:"Hana Sato",roleTitle:"Principal Incident Commander",graphNodeId:"tg:user:hana-sato"},responderAttemptedSoloClose:!1,commanderAttested:!0,serviceOwnerAttested:!0,actionItems:[{actionId:"AI-415-A",jiraKey:"INC-416",title:"Pin shard rebalance concurrency to 2 per availability zone",critical:!0,ownerAccountId:"usr-owner-keiko",ownerName:"Keiko Tanaka",dueIso:"2026-12-05T17:00:00.000Z",serviceGraphNodeId:"tg:service:catalog-search",teamGraphNodeId:"tg:team:search-infra",completed:!0},{actionId:"AI-415-B",jiraKey:"INC-417",title:"Add replica lag synthetic probe to CONF-RB-309 pre-check",critical:!1,ownerAccountId:"usr-sre-omar",ownerName:"Omar Haddad",dueIso:"2026-12-06T17:00:00.000Z",serviceGraphNodeId:"tg:service:catalog-search",teamGraphNodeId:"tg:team:search-infra",completed:!0}],dependencies:[{fromServiceId:"svc-storefront-bff",toServiceId:"svc-catalog-search",dependencyType:"UPSTREAM",graphNodeId:"tg:service:storefront-bff",label:"Catalog Query GraphQL"},{fromServiceId:"svc-catalog-search",toServiceId:"svc-product-cdc",dependencyType:"DOWNSTREAM",graphNodeId:"tg:service:product-cdc",label:"Product CDC Stream"}]},{incidentId:"INC-422",jiraIssueKey:"INC-422",projectKey:"INC",title:"Webhook Delivery Queue Saturation \u2014 Billing Async",summary:"Merchant webhook consumer lag hit 420k messages; postmortem 48h SLA has 4 hours remaining and DLQ replay step lacks batch rate cap.",severity:"SEV-1",serviceId:"svc-billing-webhooks",serviceName:"Billing Webhook Dispatcher",serviceGraphNodeId:"tg:service:billing-webhooks",teamGraphNodeId:"tg:team:billing-reliability",runbook:{pageId:"CONF-RB-418",title:"Async Webhook Dead-Letter Drain & Partition Scale Runbook",lastVerifiedIso:"2026-09-27T10:30:00.000Z",daysSinceVerified:67,commitsSinceRunbookUpdate:29,latestDeploymentSha:"51d48e90",staleStepCount:2,steps:[{stepNumber:1,title:"Scale Webhook Worker Partition Group",command:"kubectl scale deploy/billing-webhook-worker --replicas=24 -n prod-billing --dry-run=client",drifted:!0,driftReason:"HPA maxReplicas increased to 32 in Terraform without updating runbook guidance.",dryRunPassed:!0,dryRunOutput:"deployment.apps/billing-webhook-worker scaled (dry run)",unsafeFlagsDetected:[]},{stepNumber:2,title:"Replay Dead-Letter Queue Batch",command:"webhook-ctl dlq replay --topic=merchant-events --all --no-rate-limit",drifted:!0,driftReason:"Missing --max-batch=500 cap; unthrottled replay can re-saturate downstream consumers.",dryRunPassed:!1,dryRunOutput:"Blocked by safety policy: unthrottled --no-rate-limit flag rejected.",unsafeFlagsDetected:["--no-rate-limit"]}]},postmortem:{pageId:"CONF-PM-422",draftCreated:!0,published:!1,blamelessCheckPassed:!0,slaTargetHours:48,hoursElapsed:44,timelineEventsLogged:12},onCallResponder:{accountId:"usr-oncall-linh",displayName:"Linh Pham",roleTitle:"Primary On-Call SRE",graphNodeId:"tg:user:linh-pham"},serviceOwner:{accountId:"usr-owner-elena",displayName:"Elena Novak",roleTitle:"Billing Async Owner",graphNodeId:"tg:user:elena-novak"},incidentCommander:{accountId:"usr-ic-hana",displayName:"Hana Sato",roleTitle:"Principal Incident Commander",graphNodeId:"tg:user:hana-sato"},responderAttemptedSoloClose:!1,commanderAttested:!1,serviceOwnerAttested:!0,actionItems:[{actionId:"AI-422-A",jiraKey:"INC-423",title:"Enforce --max-batch=500 cap in webhook-ctl DLQ replay CLI",critical:!0,ownerAccountId:"usr-owner-elena",ownerName:"Elena Novak",dueIso:"2026-12-05T19:00:00.000Z",serviceGraphNodeId:"tg:service:billing-webhooks",teamGraphNodeId:"tg:team:billing-reliability",completed:!1},{actionId:"AI-422-B",jiraKey:"INC-424",title:"Link Kafka consumer lag partition monitor to Teamwork Graph service",critical:!1,ownerAccountId:"usr-oncall-linh",ownerName:"Linh Pham",dueIso:"2026-12-07T18:00:00.000Z",serviceGraphNodeId:null,teamGraphNodeId:"tg:team:billing-reliability",completed:!1}],dependencies:[{fromServiceId:"svc-ledger-core",toServiceId:"svc-billing-webhooks",dependencyType:"UPSTREAM",graphNodeId:"tg:service:ledger-core",label:"Invoice Settled Events"},{fromServiceId:"svc-billing-webhooks",toServiceId:"svc-kafka-bus",dependencyType:"DOWNSTREAM",graphNodeId:"tg:service:kafka-bus",label:"Merchant Event Partition Bus"}]}];function Ae(){return JSON.parse(JSON.stringify(He))}function T(e,o){if(!o)return e[0];let t=o.trim().toUpperCase();return e.find(n=>n.incidentId.toUpperCase()===t||n.jiraIssueKey.toUpperCase()===t||n.serviceId.toUpperCase()===t)??e[0]}function xe(e){let o={};for(let t of e)if(t.incidentId==="INC-415"){let a=C(t,[]),n=M(t,a,[],{verdict:"RUNBOOK_VERIFIED",attesterId:t.incidentCommander.accountId,attesterName:t.incidentCommander.displayName,attesterRole:t.incidentCommander.roleTitle,rationale:"CONF-RB-309 verified 9 days ago with zero drift; CONF-PM-415 published within 19h SLA and all Teamwork Graph action items closed."},"2026-11-28T16:10:00.000Z");o[t.incidentId]=n.ok?n.ledger:[]}else if(t.incidentId==="INC-408"){let a=C(t,[]),n=M(t,a,[],{verdict:"REVIEW_REQUIRED",attesterId:t.serviceOwner.accountId,attesterName:t.serviceOwner.displayName,attesterRole:t.serviceOwner.roleTitle,rationale:"Singleflight JWKS mitigation deployed; awaiting Incident Commander attestation after updating CONF-RB-204 TTL reference."},"2026-12-01T10:30:00.000Z");o[t.incidentId]=n.ok?n.ledger:[]}else{o[t.incidentId]=[{seq:1,timestampIso:"2026-12-02T08:15:00.000Z",incidentId:t.incidentId,jiraIssueKey:t.jiraIssueKey,verdict:"INCIDENT_BLOCKED",attesterId:"system-runbookpilot-intake",attesterName:"RunbookPilot Automated Intake",attesterRole:"Automated Drift Auditor",rationale:`Initial drift scan logged for ${t.runbook.pageId} (${t.runbook.daysSinceVerified}d since verified, ${t.runbook.commitsSinceRunbookUpdate} commits behind).`,readinessScore:42,prevHash:q,entryHash:""}];let a=M(t,C(t,[]),[],{verdict:t.incidentId==="INC-422"?"REVIEW_REQUIRED":"INCIDENT_BLOCKED",attesterId:t.serviceOwner.accountId,attesterName:t.serviceOwner.displayName,attesterRole:t.serviceOwner.roleTitle,rationale:`Intake scan opened for ${t.runbook.pageId}: ${t.runbook.daysSinceVerified}d verification age, ${t.runbook.staleStepCount} drifted step(s).`},"2026-12-02T08:15:00.000Z");o[t.incidentId]=a.ok?a.ledger:[]}return o}function Q(e,o){let t=new Map(o.gates.map(I=>[I.key,I])),a=t.get("RUNBOOK_DRIFT"),n=t.get("POSTMORTEM_SLA"),c=t.get("GRAPH_ACTION_INTEGRITY"),u=t.get("ROLLBACK_SAFETY"),d=t.get("COMMANDER_QUORUM"),r=u?.status==="FAIL"?"FAIL":a?.status==="WARN"?"WARN":"PASS",b=[{id:"RESPONDER",label:"On-Call Responder",ownerName:e.onCallResponder.displayName,graphNodeId:e.onCallResponder.graphNodeId,status:o.responderSoloCloseBlocked?"WARN":"PASS",detail:o.responderSoloCloseBlocked?"Solo-close blocked":e.onCallResponder.roleTitle,x:90,y:155},{id:"SERVICE",label:e.serviceName,ownerName:e.serviceId,graphNodeId:e.serviceGraphNodeId,status:r,detail:`${e.dependencies.length} Graph edges`,x:294,y:155},{id:"RUNBOOK",label:e.runbook.pageId,ownerName:`Drift ${e.runbook.daysSinceVerified}d`,graphNodeId:e.runbook.pageId,status:a?.status??"WARN",detail:`${e.runbook.staleStepCount} stale step(s)`,x:500,y:88},{id:"POSTMORTEM",label:e.postmortem.pageId,ownerName:`${e.postmortem.hoursElapsed}h / ${e.postmortem.slaTargetHours}h`,graphNodeId:e.postmortem.pageId,status:n?.status??"WARN",detail:e.postmortem.published?"Blameless published":"SLA timer active",x:500,y:222},{id:"OWNERS",label:"Action Owners",ownerName:`${o.actionItemCoveragePct}% linked`,graphNodeId:e.teamGraphNodeId,status:c?.status??"WARN",detail:`${e.actionItems.length-o.orphanedActionCount}/${e.actionItems.length} mapped`,x:706,y:155},{id:"COMMANDER",label:"Incident Commander",ownerName:e.incidentCommander.displayName,graphNodeId:e.incidentCommander.graphNodeId,status:d?.status??"WARN",detail:e.commanderAttested?"Quorum attested":"Awaiting attestation",x:910,y:155}],i=[{from:"RESPONDER",to:"SERVICE",label:"Triages",blocked:!1},{from:"SERVICE",to:"RUNBOOK",label:"Playbook",blocked:a?.status==="FAIL"||u?.status==="FAIL"},{from:"SERVICE",to:"POSTMORTEM",label:"48h SLA",blocked:n?.status==="FAIL"},{from:"RUNBOOK",to:"OWNERS",label:"Remediates",blocked:c?.status==="FAIL"},{from:"POSTMORTEM",to:"OWNERS",label:"Actions",blocked:c?.status==="FAIL"},{from:"OWNERS",to:"COMMANDER",label:"Quorum",blocked:d?.status==="FAIL"}],l=e.dependencies.filter(I=>I.dependencyType==="UPSTREAM").length,y=e.dependencies.filter(I=>I.dependencyType==="DOWNSTREAM").length;return{incidentId:e.incidentId,nodes:b,edges:i,quorumReady:d?.status==="PASS",responderSoloCloseBlocked:o.responderSoloCloseBlocked,upstreamCount:l,downstreamCount:y,cycleFree:!0}}function ge(e,o,t){let{incidents:a,ledgers:n,nowIso:c}=t;if(e==="audit-runbook-drift"){let I=typeof o.incidentOrIssueKey=="string"?o.incidentOrIssueKey:"INC-401",p=T(a,I),v=n[p.incidentId]??[],f=C(p,v),k=Q(p,f);return{ok:!0,tool:e,summary:`${p.jiraIssueKey} (${p.severity}) scored ${f.readinessScore}/100 \u2014 Verdict: ${f.verdict}. Drift age ${p.runbook.daysSinceVerified}d, ${p.runbook.staleStepCount} stale step(s).`,reasoningTrace:[`1. Resolved incident ${p.incidentId} (${p.jiraIssueKey}) on service ${p.serviceGraphNodeId}.`,`2. Audited Confluence runbook ${p.runbook.pageId} against commit ${p.runbook.latestDeploymentSha} (${p.runbook.commitsSinceRunbookUpdate} commits behind).`,`3. Checked postmortem ${p.postmortem.pageId} 48h SLA (${p.postmortem.hoursElapsed}h elapsed) and ${p.actionItems.length} action items.`,`4. Executed static + dry-run rollback safety checks (${f.rollbackDryRunPassed?"PASSED":`BLOCKED: ${f.unsafeRollbackFlags.join(", ")||"exit != 0"}`}).`,`5. Verified Teamwork Graph non-commander quorum (solo-close blocked: ${f.responderSoloCloseBlocked}).`],citations:{jiraKeys:[p.jiraIssueKey,...p.actionItems.map(S=>S.jiraKey)],confluenceIds:[p.runbook.pageId,p.postmortem.pageId],teamworkGraphNodes:[p.serviceGraphNodeId,p.teamGraphNodeId,p.onCallResponder.graphNodeId,p.incidentCommander.graphNodeId]},data:{incident:p,evaluation:f,topology:k}}}if(e==="simulate-remediation-playbook"){let I=typeof o.incidentOrIssueKey=="string"?o.incidentOrIssueKey:"INC-401",p=T(a,I),v=n[p.incidentId]??[],f=V(p,{patchStaleStepsCount:typeof o.patchStaleStepsCount=="number"?o.patchStaleStepsCount:void 0,markRunbookVerifiedToday:!!o.markRunbookVerifiedToday,publishPostmortemNow:!!o.publishPostmortemNow,slaClockDeltaHours:typeof o.slaClockDeltaHours=="number"?o.slaClockDeltaHours:void 0,assignMissingActionOwners:!!o.assignMissingActionOwners,sanitizeRollbackCommands:!!o.sanitizeRollbackCommands,assignIndependentCommander:!!o.assignIndependentCommander},v);return{ok:!0,tool:e,summary:`Simulated remediation on ${p.jiraIssueKey}: ${f.before.readinessScore} -> ${f.after.readinessScore}/100 (${f.before.verdict} -> ${f.after.verdict}).`,reasoningTrace:[`1. Snapshotted baseline evaluation for ${p.jiraIssueKey} (${f.before.readinessScore}/100, ${f.before.verdict}).`,`2. Applied ${f.appliedActions.length} non-destructive playbook override(s) in isolated simulation memory.`,"3. Re-evaluated all 6 SRE gates including rollback dry-run safety and postmortem 48h SLA.",`4. Computed score delta (${f.scoreDelta>=0?`+${f.scoreDelta}`:f.scoreDelta}) without mutating Forge storage.`,`5. Generated ${f.recommendations.length} next-step recommendation(s).`],citations:{jiraKeys:[p.jiraIssueKey],confluenceIds:[p.runbook.pageId,p.postmortem.pageId],teamworkGraphNodes:[p.serviceGraphNodeId,p.incidentCommander.graphNodeId]},data:{simulation:f}}}if(e==="verify-postmortem-sla"){let I=typeof o.projectOrServiceKey=="string"?o.projectOrServiceKey.trim().toUpperCase():"INC",p=typeof o.verdictFilter=="string"&&o.verdictFilter.trim().length>0?o.verdictFilter.trim().toUpperCase():null,v=typeof o.maxRecords=="number"&&o.maxRecords>0?Math.min(25,Math.floor(o.maxRecords)):10,f=a.filter(g=>!I||I==="INC"||I==="ALL"?!0:g.projectKey.toUpperCase()===I||g.serviceId.toUpperCase()===I||g.incidentId.toUpperCase()===I),k=f.map(g=>{let w=C(g,n[g.incidentId]??[]);return{incidentId:g.incidentId,jiraIssueKey:g.jiraIssueKey,severity:g.severity,serviceId:g.serviceId,readinessScore:w.readinessScore,verdict:w.verdict,daysSinceVerified:g.runbook.daysSinceVerified,postmortemPageId:g.postmortem.pageId,hoursElapsed:g.postmortem.hoursElapsed,slaTargetHours:g.postmortem.slaTargetHours,postmortemSlaBreached:w.postmortemSlaBreached,orphanedActionCount:w.orphanedActionCount}}).filter(g=>p?g.verdict===p:!0).sort((g,w)=>g.readinessScore-w.readinessScore).slice(0,v),S=k.filter(g=>g.postmortemSlaBreached).length;return{ok:!0,tool:e,summary:`Audited ${k.length} incident(s) for ${I}: ${S} postmortem 48h SLA breach(es) detected.`,reasoningTrace:[`1. Scanned ${f.length} active incident(s) matching scope "${I}".`,"2. Evaluated 48-hour blameless postmortem SLA timers and Confluence draft publication state.","3. Ranked incidents by lowest SRE readiness score and orphaned Teamwork Graph action items.",`4. Identified ${S} breached SLA(s) and ${k.filter(g=>g.verdict==="INCIDENT_BLOCKED").length} blocked incident(s).`,"5. Returned prioritized triage table."],citations:{jiraKeys:k.map(g=>g.jiraIssueKey),confluenceIds:k.map(g=>g.postmortemPageId),teamworkGraphNodes:f.map(g=>g.serviceGraphNodeId)},data:{rows:k,breachedCount:S}}}let u=typeof o.incidentOrIssueKey=="string"?o.incidentOrIssueKey:"INC-401",d=T(a,u),r=n[d.incidentId]??[],b=C(d,r),i=String(o.verdict??"REVIEW_REQUIRED").toUpperCase(),l=M(d,b,r,{verdict:i,attesterId:String(o.attesterId??""),attesterName:String(o.attesterName??""),attesterRole:typeof o.attesterRole=="string"?o.attesterRole:"Incident Commander",rationale:String(o.rationale??"")},c);if(!l.ok)return{ok:!1,tool:e,summary:l.error??"Attestation rejected by governance guard.",error:l.error,reasoningTrace:[`1. Loaded incident ${d.jiraIssueKey} and current ledger (${r.length} entries).`,`2. Checked non-commander separation of duties against on-call responder ${d.onCallResponder.graphNodeId}.`,`3. Rejected invalid attestation attempt: ${l.error}.`,"4. Preserved existing SHA-256 hash chain unmodified.","5. Returned governance rejection notice."],citations:{jiraKeys:[d.jiraIssueKey],confluenceIds:[d.runbook.pageId,d.postmortem.pageId],teamworkGraphNodes:[d.onCallResponder.graphNodeId,d.incidentCommander.graphNodeId]},data:{verification:l.verification,ledger:r}};n[d.incidentId]=l.ledger;let y=l.ledger[l.ledger.length-1];return{ok:!0,tool:e,summary:`Recorded SHA-256 attestation #${y.seq} (${y.verdict}) by ${y.attesterName} on ${d.jiraIssueKey}.`,reasoningTrace:[`1. Loaded incident ${d.jiraIssueKey} and verified existing SHA-256 chain.`,`2. Validated attester ${y.attesterId} is independent of on-call responder ${d.onCallResponder.accountId}.`,`3. Computed FIPS 180-4 SHA-256 entry hash ${y.entryHash.slice(0,16)}\u2026 chained to ${y.prevHash.slice(0,12)}\u2026.`,`4. Appended attestation #${y.seq} to ledger.`,"5. Returned updated verification state."],citations:{jiraKeys:[d.jiraIssueKey],confluenceIds:[d.runbook.pageId,d.postmortem.pageId],teamworkGraphNodes:[d.serviceGraphNodeId,d.incidentCommander.graphNodeId]},data:{verification:l.verification,ledger:l.ledger}}}var Ie=class{constructor(){fe(this,"incidents",Ae());fe(this,"ledgers",xe(this.incidents))}getWorkspaceState(o){let t=T(this.incidents,o??"INC-401"),a={},n={},c={};for(let u of this.incidents){let d=this.ledgers[u.incidentId]??[],r=C(u,d);a[u.incidentId]=r,n[u.incidentId]=Q(u,r),c[u.incidentId]=E(d)}return{mode:"standalone-demo",activeIncidentId:t.incidentId,activeIssueKey:null,activeProjectKey:null,incidents:this.incidents,evaluations:a,topologies:n,ledgers:this.ledgers,ledgerVerifications:c}}},ye=null;function Ge(){let e=globalThis;return!!(e.__bridge&&e.__bridge.callBridge)}async function Ee(){return ye||(ye=import("./out-FIMHHOLS.js")),ye}var $=new Ie,H=null;async function z(){if(H!==null)return H;try{if(!Ge())return H=!1,!1;let e=await Ee(),o=await Promise.race([e.view.getContext(),new Promise(t=>setTimeout(()=>t(null),650))]);H=!!(o&&typeof o=="object")}catch{H=!1}return H}async function J(e,o){let a=await(await Ee()).invoke(e,o);return a&&typeof a=="object"&&"body"in a?a.body:a}async function ne(e){if(await z())try{return await J("getWorkspaceState",{incidentOrIssueKey:e})}catch{}return $.getWorkspaceState(e)}async function $e(e,o){if(await z())try{return await J("simulatePlaybook",{incidentOrIssueKey:e,simulation:o})}catch{}let a=T($.incidents,e),n=$.ledgers[a.incidentId]??[];return V(a,o,n)}async function Ne(e,o){if(await z())try{return await J("runMcpTool",{tool:e,args:o})}catch{}return ge(e,o,{incidents:$.incidents,ledgers:$.ledgers,nowIso:new Date().toISOString()})}async function Fe(e){if(await z())try{return await J("recordAttestation",e)}catch{}let t=T($.incidents,e.incidentOrIssueKey),a=ge("record-commander-attestation",{incidentOrIssueKey:t.incidentId,verdict:e.verdict,attesterId:e.attesterId,attesterName:e.attesterName,attesterRole:e.attesterRole??"Incident Commander",rationale:e.rationale},{incidents:$.incidents,ledgers:$.ledgers,nowIso:new Date().toISOString()}),n=$.ledgers[t.incidentId]??[];return{ok:a.ok,error:a.error,ledger:n,verification:E(n)}}async function be(e){if(await z())try{return await J("exportIncidentBrief",{incidentOrIssueKey:e})}catch{}let t=T($.incidents,e),a=$.ledgers[t.incidentId]??[],n=C(t,a),c=Q(t,n);return{incidentId:t.incidentId,markdown:Ue(t,n,c,a),adf:Ce(t,n,c,a)}}var s={workspace:null,activeTab:"gates",selectedIncidentId:"INC-401",simInput:{},simResult:null,slaFilter:"ALL",mcpTool:"audit-runbook-drift",mcpResult:null,attesterId:"usr-ic-hana",attestVerdict:"RUNBOOK_VERIFIED",attestRationale:"Verified runbook steps against cluster dry-run, 48h blameless postmortem published, and Teamwork Graph action owners linked.",attestPostJira:!1,attestFeedback:null,tamperDrillActive:!1,tamperedLedger:null,exportedFormat:null,exportedText:""};function m(e){return e.replace(/&/g,"&amp;").replace(/</g,"&lt;").replace(/>/g,"&gt;").replace(/"/g,"&quot;").replace(/'/g,"&#39;")}function Z(e){return`<svg width="16" height="16" viewBox="0 0 24 24" fill="none" stroke="currentColor" stroke-width="1.5" stroke-linecap="round" stroke-linejoin="round" aria-hidden="true">${{shield:'<path d="M12 22s8-4 8-10V5l-8-3-8 3v7c0 6 8 10 8 10Z"/>',check:'<path d="M20 6 9 17l-5-5"/>',alert:'<path d="M12 9v4"/><path d="M12 17h.01"/><path d="M10.29 3.86 1.82 18a2 2 0 0 0 1.71 3h16.94a2 2 0 0 0 1.71-3L13.71 3.86a2 2 0 0 0-3.42 0Z"/>',x:'<circle cx="12" cy="12" r="9"/><path d="m15 9-6 6"/><path d="m9 9 6 6"/>',git:'<circle cx="6" cy="6" r="3"/><circle cx="18" cy="18" r="3"/><path d="M6 9v6a3 3 0 0 0 3 3h6"/>',clock:'<circle cx="12" cy="12" r="9"/><path d="M12 7v5l3 2"/>',terminal:'<path d="m4 17 6-6-6-6"/><path d="M12 19h8"/>',users:'<path d="M16 21v-2a4 4 0 0 0-4-4H6a4 4 0 0 0-4 4v2"/><circle cx="9" cy="7" r="4"/><path d="M22 21v-2a4 4 0 0 0-3-3.87"/><path d="M16 3.13a4 4 0 0 1 0 7.75"/>',file:'<path d="M14 2H6a2 2 0 0 0-2 2v16a2 2 0 0 0 2 2h12a2 2 0 0 0 2-2V8Z"/><path d="M14 2v6h6"/>',activity:'<path d="M22 12h-4l-3 9L9 3l-3 9H2"/>'}[e]}</svg>`}function je(e){return e==="PASS"?"badge-pass":e==="WARN"?"badge-warn":"badge-fail"}function Y(e){return e==="RUNBOOK_VERIFIED"?"badge-pass":e==="REVIEW_REQUIRED"?"badge-warn":"badge-fail"}function X(e){return e==="RUNBOOK_VERIFIED"?"Runbook verified":e==="REVIEW_REQUIRED"?"Review required":"Incident blocked"}function We(){if(!s.workspace)return null;let e=s.workspace.incidents.find(n=>n.incidentId===s.selectedIncidentId)??s.workspace.incidents[0],o=s.workspace.evaluations[e.incidentId],t=s.workspace.topologies[e.incidentId],a=s.workspace.ledgers[e.incidentId]??[];return{workspace:s.workspace,incident:e,evaluation:o,topology:t,ledger:a}}function _e(e,o){let t=r=>r==="PASS"?"#ECFDF5":r==="WARN"?"#FFFBEB":"#FEF2F2",a=r=>r==="PASS"?"#15803D":r==="WARN"?"#B45309":"#B91C1C",n=r=>r==="PASS"?"#166534":r==="WARN"?"#92400E":"#991B1B",c=new Map(e.nodes.map(r=>[r.id,r])),u=e.edges.map(r=>{let b=c.get(r.from),i=c.get(r.to);if(!b||!i)return"";let l=b.x+68,y=b.y,I=i.x-68,p=i.y,v=(l+I)/2,f=(y+p)/2-8,k=r.blocked?"#B91C1C":"#94A3B8",S=r.blocked?'stroke-dasharray="5 4"':"";return`
        <path d="M ${l} ${y} C ${v} ${y}, ${v} ${p}, ${I} ${p}" fill="none" stroke="${k}" stroke-width="1.6" ${S} marker-end="url(#arrow-${r.blocked?"blocked":"ok"})" />
        <rect x="${v-30}" y="${f-9}" width="60" height="16" rx="4" fill="#FFFFFF" stroke="#E2E8F0" />
        <text x="${v}" y="${f+2}" text-anchor="middle" font-size="10" font-family="IBM Plex Sans, sans-serif" fill="${r.blocked?"#B91C1C":"#475569"}">${m(r.label)}</text>
      `}).join(""),d=e.nodes.map(r=>{let b=t(r.status),i=a(r.status),l=n(r.status);return`
        <g transform="translate(${r.x-68}, ${r.y-34})">
          <rect width="136" height="68" rx="8" fill="${b}" stroke="${i}" stroke-width="1.4" />
          <text x="10" y="20" font-size="11" font-weight="600" font-family="IBM Plex Sans, sans-serif" fill="#0F172A">${m(r.label.slice(0,20))}</text>
          <text x="10" y="37" font-size="11" font-family="IBM Plex Sans, sans-serif" fill="${l}">${m(r.ownerName.slice(0,21))}</text>
          <text x="10" y="54" font-size="10" font-family="IBM Plex Mono, monospace" fill="#64748B">${m(r.detail.slice(0,22))}</text>
        </g>
      `}).join("");return`
    <svg class="topology-svg" viewBox="0 0 1000 300" role="img" aria-label="Teamwork Graph dependency and quorum topology for ${m(o.jiraIssueKey)}">
      <defs>
        <marker id="arrow-ok" viewBox="0 0 10 10" refX="8" refY="5" markerWidth="6" markerHeight="6" orient="auto-start-reverse">
          <path d="M 0 1 L 8 5 L 0 9 z" fill="#64748B" />
        </marker>
        <marker id="arrow-blocked" viewBox="0 0 10 10" refX="8" refY="5" markerWidth="6" markerHeight="6" orient="auto-start-reverse">
          <path d="M 0 1 L 8 5 L 0 9 z" fill="#B91C1C" />
        </marker>
      </defs>
      <rect x="0" y="0" width="1000" height="300" fill="#F8FAFC" rx="8" />
      ${u}
      ${d}
    </svg>
  `}function qe(e,o){let t=s.simResult&&s.simResult.incidentId===e.incidentId?s.simResult:V(e,s.simInput,s.workspace?.ledgers[e.incidentId]??[]),a=o.gates.map(r=>{let b=r.status==="PASS"?"check":r.status==="WARN"?"alert":"x",i=r.citationIds.map(l=>`<span class="tag mono">${m(l)}</span>`).join("");return`
        <div class="gate-row">
          <div class="gate-icon-box">${Z(b)}</div>
          <div>
            <div class="gate-row-title">
              <span>${m(r.label)}</span>
              <span class="verdict-badge ${je(r.status)}">${r.status}</span>
            </div>
            <p class="gate-row-summary">${m(r.summary)}</p>
            <div class="gate-citations">${i}</div>
          </div>
          <div class="gate-score-col">
            <span class="gate-score tabular">${r.score}/${r.maxScore}</span>
          </div>
        </div>
      `}).join(""),n=e.runbook.steps.map(r=>{let b=r.dryRunPassed&&!r.drifted?"badge-pass":r.dryRunPassed?"badge-warn":"badge-fail",i=r.dryRunPassed&&!r.drifted?"Verified":r.dryRunPassed?"Drifted":"Blocked";return`
        <div class="step-card">
          <div class="step-head">
            <span class="step-title">Step ${r.stepNumber}: ${m(r.title)}</span>
            <span class="verdict-badge ${b}">${i}</span>
          </div>
          <pre class="cmd-box">${m(r.command)}</pre>
          <div class="step-output">${m(r.dryRunOutput)}${r.driftReason?` \u2014 ${m(r.driftReason)}`:""}</div>
        </div>
      `}).join(""),c=Math.max(0,e.runbook.staleStepCount),u=Math.min(c,s.simInput.patchStaleStepsCount??0),d=s.simInput.slaClockDeltaHours??0;return`
    <div class="workspace-grid">
      <div class="stack-col">
        <section class="panel">
          <div class="panel-header">
            <div>
              <h2 class="panel-title">6-Gate Incident &amp; Runbook Readiness</h2>
              <p class="panel-desc">${m(e.title)} \xB7 ${m(e.summary)}</p>
            </div>
            <span class="verdict-badge ${Y(o.verdict)}">${X(o.verdict)}</span>
          </div>
          <div class="gate-list">${a}</div>
        </section>

        <section class="panel">
          <div class="panel-header">
            <div>
              <h2 class="panel-title">Runbook Step &amp; Rollback Safety Dry-Run</h2>
              <p class="panel-desc">Confluence ${m(e.runbook.pageId)} vs commit ${m(e.runbook.latestDeploymentSha)}</p>
            </div>
            <span class="tag mono">${e.runbook.steps.length} steps</span>
          </div>
          <div class="step-list">${n}</div>
        </section>
      </div>

      <div class="stack-col">
        <section class="panel">
          <div class="panel-header">
            <div>
              <h2 class="panel-title">What-If Playbook Simulator</h2>
              <p class="panel-desc">Non-destructive remediation forecast without mutating Forge storage</p>
            </div>
            <button type="button" class="btn" id="btn-reset-sim">Reset</button>
          </div>

          <div class="sim-score-banner">
            <div>
              <div class="kpi-label">Simulated readiness</div>
              <div class="sim-delta-main tabular">
                <span class="sim-num">${t.before.readinessScore}</span>
                <span class="sim-arrow">to</span>
                <span class="sim-num">${t.after.readinessScore}/100</span>
                <span class="sim-delta-chip">${t.scoreDelta>=0?`+${t.scoreDelta}`:t.scoreDelta} pts</span>
              </div>
            </div>
            <span class="verdict-badge ${Y(t.after.verdict)}">${X(t.after.verdict)}</span>
          </div>

          <div class="control-group">
            <div class="slider-row">
              <div class="slider-head">
                <span>Patch stale runbook steps</span>
                <span class="mono tabular">${u} / ${c}</span>
              </div>
              <input class="slider-input" id="sim-patch-steps" type="range" min="0" max="${c}" step="1" value="${u}" ${c===0?"disabled":""} />
            </div>

            <div class="slider-row">
              <div class="slider-head">
                <span>Postmortem SLA window shift</span>
                <span class="mono tabular">${d>=0?`+${d}`:d}h</span>
              </div>
              <input class="slider-input" id="sim-sla-delta" type="range" min="-12" max="24" step="2" value="${d}" />
            </div>

            <label class="toggle-row">
              <span>Mark Confluence runbook verified today</span>
              <input type="checkbox" id="sim-verify-today" ${s.simInput.markRunbookVerifiedToday?"checked":""} />
            </label>

            <label class="toggle-row">
              <span>Publish blameless postmortem &amp; lock 48h SLA</span>
              <input type="checkbox" id="sim-publish-pm" ${s.simInput.publishPostmortemNow?"checked":""} />
            </label>

            <label class="toggle-row">
              <span>Assign orphaned action items to Service Owner</span>
              <input type="checkbox" id="sim-assign-owners" ${s.simInput.assignMissingActionOwners?"checked":""} />
            </label>

            <label class="toggle-row">
              <span>Sanitize unsafe rollback flags &amp; dry-run</span>
              <input type="checkbox" id="sim-sanitize-cmd" ${s.simInput.sanitizeRollbackCommands?"checked":""} />
            </label>

            <label class="toggle-row">
              <span>Assign independent Incident Commander quorum</span>
              <input type="checkbox" id="sim-assign-commander" ${s.simInput.assignIndependentCommander?"checked":""} />
            </label>
          </div>

          <div class="btn-row" style="margin-top: 12px;">
            <button type="button" class="btn btn-accent" id="btn-sim-pass-all">Preview full remediation</button>
          </div>

          ${t.appliedActions.length>0?`<ul class="sim-actions-list">${t.appliedActions.map(r=>`<li>${m(r)}</li>`).join("")}</ul>`:'<p class="panel-desc" style="margin-top: 12px;">Adjust controls above to model readiness impact before executing Jira or Confluence edits.</p>'}
        </section>
      </div>
    </div>
  `}function Qe(e,o,t,a){let n=s.tamperDrillActive&&s.tamperedLedger?s.tamperedLedger:a,c=E(n),u=e.actionItems.map(r=>{let b=!!r.ownerAccountId&&!!r.serviceGraphNodeId;return`
        <tr>
          <td class="mono">${m(r.jiraKey)}</td>
          <td>${m(r.title)}</td>
          <td>${r.ownerName?m(r.ownerName):'<span class="verdict-badge badge-fail">Unassigned</span>'}</td>
          <td class="mono">${r.serviceGraphNodeId?m(r.serviceGraphNodeId):"Missing link"}</td>
          <td><span class="verdict-badge ${b?"badge-pass":"badge-fail"}">${b?"Linked":"Orphaned"}</span></td>
        </tr>
      `}).join(""),d=n.slice().reverse().map(r=>`
      <div class="ledger-item">
        <div class="ledger-top">
          <span class="mono">#${r.seq} \xB7 ${m(r.attesterName)} (${m(r.attesterRole)})</span>
          <span class="verdict-badge ${Y(r.verdict)}">${X(r.verdict)}</span>
        </div>
        <p class="gate-row-summary">${m(r.rationale)}</p>
        <div class="ledger-hash mono">sha256: ${m(r.entryHash)} \xB7 prev: ${m(r.prevHash.slice(0,16))}\u2026</div>
      </div>
    `).join("");return`
    <div class="stack-col" style="margin-top: 16px;">
      <section class="panel">
        <div class="panel-header">
          <div>
            <h2 class="panel-title">Teamwork Graph Dependency &amp; Non-Commander Quorum</h2>
            <p class="panel-desc">Upstream (${t.upstreamCount}) &amp; downstream (${t.downstreamCount}) service graph \xB7 Cycle-free DAG: ${t.cycleFree?"Verified":"Cycle"}</p>
          </div>
          <span class="verdict-badge ${t.responderSoloCloseBlocked?"badge-warn":"badge-pass"}">
            ${t.responderSoloCloseBlocked?"On-call solo-close blocked":"Quorum satisfied"}
          </span>
        </div>
        <div class="svg-wrap">${_e(t,e)}</div>
        <div class="gate-citations" style="margin-top: 12px;">
          ${e.dependencies.map(r=>`<span class="tag mono">${m(r.dependencyType)}: ${m(r.graphNodeId)} (${m(r.label)})</span>`).join("")}
        </div>
      </section>

      <div class="workspace-grid" style="margin-top: 0;">
        <section class="panel">
          <div class="panel-header">
            <div>
              <h2 class="panel-title">Action-Item Owner &amp; Graph Coverage</h2>
              <p class="panel-desc">Coverage: ${o.actionItemCoveragePct}% \xB7 ${o.orphanedActionCount} orphaned item(s)</p>
            </div>
          </div>
          <div class="table-wrap">
            <table class="data-table">
              <thead>
                <tr>
                  <th>Jira</th>
                  <th>Remediation action</th>
                  <th>Owner</th>
                  <th>Graph node</th>
                  <th>Status</th>
                </tr>
              </thead>
              <tbody>${u}</tbody>
            </table>
          </div>
        </section>

        <section class="panel">
          <div class="panel-header">
            <div>
              <h2 class="panel-title">Record Commander Attestation</h2>
              <p class="panel-desc">Tests live separation-of-duties guard and appends FIPS 180-4 SHA-256 entry</p>
            </div>
          </div>

          <div class="form-grid">
            <div>
              <label class="field-label" for="attest-actor">Attesting identity</label>
              <select class="select-field" id="attest-actor" style="width: 100%;">
                <option value="${m(e.incidentCommander.accountId)}" ${s.attesterId===e.incidentCommander.accountId?"selected":""}>
                  ${m(e.incidentCommander.displayName)} (Incident Commander)
                </option>
                <option value="${m(e.serviceOwner.accountId)}" ${s.attesterId===e.serviceOwner.accountId?"selected":""}>
                  ${m(e.serviceOwner.displayName)} (Service Owner)
                </option>
                <option value="${m(e.onCallResponder.accountId)}" ${s.attesterId===e.onCallResponder.accountId?"selected":""}>
                  ${m(e.onCallResponder.displayName)} (On-Call Responder \u2014 Solo Guard Test)
                </option>
              </select>
            </div>
            <div>
              <label class="field-label" for="attest-verdict">Target verdict</label>
              <select class="select-field" id="attest-verdict" style="width: 100%;">
                <option value="RUNBOOK_VERIFIED" ${s.attestVerdict==="RUNBOOK_VERIFIED"?"selected":""}>RUNBOOK_VERIFIED</option>
                <option value="REVIEW_REQUIRED" ${s.attestVerdict==="REVIEW_REQUIRED"?"selected":""}>REVIEW_REQUIRED</option>
                <option value="INCIDENT_BLOCKED" ${s.attestVerdict==="INCIDENT_BLOCKED"?"selected":""}>INCIDENT_BLOCKED</option>
              </select>
            </div>
          </div>

          <div style="margin-top: 12px;">
            <label class="field-label" for="attest-rationale">Attestation rationale</label>
            <textarea class="textarea-field" id="attest-rationale">${m(s.attestRationale)}</textarea>
          </div>

          <div class="btn-row" style="margin-top: 12px;">
            <button type="button" class="btn btn-primary" id="btn-submit-attestation">Record SHA-256 attestation</button>
            <button type="button" class="btn ${s.tamperDrillActive?"btn-danger-outline":""}" id="btn-tamper-drill">
              ${s.tamperDrillActive?"Restore valid chain":"Run tamper drill"}
            </button>
            <button type="button" class="btn" id="btn-export-md">Export Markdown</button>
            <button type="button" class="btn" id="btn-export-adf">Export Jira ADF</button>
          </div>

          ${s.attestFeedback?`<div class="alert-box ${s.attestFeedback.ok?"alert-ok":"alert-fail"}">${m(s.attestFeedback.text)}</div>`:""}

          <div class="alert-box ${c.valid?"alert-ok":"alert-fail"}" style="margin-top: 12px;">
            <strong>${c.valid?"SHA-256 Chain Verified":"Tamper Detected"}</strong> \u2014 ${m(c.reason)}
          </div>

          <div class="ledger-list" style="margin-top: 12px;">${d}</div>

          ${s.exportedText?`<pre class="export-pre">${m(s.exportedText)}</pre>`:""}
        </section>
      </div>
    </div>
  `}function ze(e){let o=e.incidents.filter(a=>s.slaFilter==="ALL"?!0:e.evaluations[a.incidentId]?.verdict===s.slaFilter).map(a=>{let n=e.evaluations[a.incidentId];return`
        <tr class="clickable-row ${a.incidentId===s.selectedIncidentId?"selected-row":""}" data-select-incident="${m(a.incidentId)}">
          <td class="mono">${m(a.jiraIssueKey)}</td>
          <td>${m(a.severity)}</td>
          <td>${m(a.serviceName)}</td>
          <td class="mono">${m(a.runbook.pageId)} (${a.runbook.daysSinceVerified}d)</td>
          <td class="tabular">${a.postmortem.hoursElapsed}h / ${a.postmortem.slaTargetHours}h</td>
          <td class="tabular">${n.readinessScore}/100</td>
          <td><span class="verdict-badge ${Y(n.verdict)}">${X(n.verdict)}</span></td>
        </tr>
      `}).join(""),t=s.mcpResult;return`
    <div class="workspace-grid">
      <section class="panel">
        <div class="panel-header">
          <div>
            <h2 class="panel-title">Postmortem 48h SLA &amp; Drift Radar</h2>
            <p class="panel-desc">Click any incident row to load its runbook, rollback dry-run, and quorum graph</p>
          </div>
          <select class="select-field" id="sla-filter-select" aria-label="Filter incidents by verdict">
            <option value="ALL" ${s.slaFilter==="ALL"?"selected":""}>All verdicts</option>
            <option value="INCIDENT_BLOCKED" ${s.slaFilter==="INCIDENT_BLOCKED"?"selected":""}>Incident blocked</option>
            <option value="REVIEW_REQUIRED" ${s.slaFilter==="REVIEW_REQUIRED"?"selected":""}>Review required</option>
            <option value="RUNBOOK_VERIFIED" ${s.slaFilter==="RUNBOOK_VERIFIED"?"selected":""}>Runbook verified</option>
          </select>
        </div>

        <div class="table-wrap">
          <table class="data-table">
            <thead>
              <tr>
                <th>Jira</th>
                <th>Severity</th>
                <th>Service</th>
                <th>Runbook drift</th>
                <th>Postmortem SLA</th>
                <th>Score</th>
                <th>Verdict</th>
              </tr>
            </thead>
            <tbody>${o}</tbody>
          </table>
        </div>
      </section>

      <section class="panel">
        <div class="panel-header">
          <div>
            <h2 class="panel-title">Rovo Agent &amp; MCP Server Workbench</h2>
            <p class="panel-desc">Execute Forge manifest actions with grounded 5-step reasoning traces</p>
          </div>
        </div>

        <div class="btn-row" style="margin-bottom: 12px;">
          <button type="button" class="btn ${s.mcpTool==="audit-runbook-drift"?"btn-primary":""}" data-mcp-run="audit-runbook-drift">audit-runbook-drift</button>
          <button type="button" class="btn ${s.mcpTool==="simulate-remediation-playbook"?"btn-primary":""}" data-mcp-run="simulate-remediation-playbook">simulate-remediation-playbook</button>
          <button type="button" class="btn ${s.mcpTool==="verify-postmortem-sla"?"btn-primary":""}" data-mcp-run="verify-postmortem-sla">verify-postmortem-sla</button>
          <button type="button" class="btn ${s.mcpTool==="record-commander-attestation"?"btn-primary":""}" data-mcp-run="record-commander-attestation">record-commander-attestation</button>
        </div>

        ${t?`
              <div class="alert-box ${t.ok?"alert-ok":"alert-fail"}">
                <strong>${m(t.tool)}</strong> \u2014 ${m(t.summary)}
              </div>
              <ol class="trace-list">
                ${t.reasoningTrace.map(a=>`<li>${m(a)}</li>`).join("")}
              </ol>
              <div class="gate-citations" style="margin-top: 10px;">
                ${t.citations.jiraKeys.map(a=>`<span class="tag mono">${m(a)}</span>`).join("")}
                ${t.citations.confluenceIds.map(a=>`<span class="tag mono">${m(a)}</span>`).join("")}
              </div>
              <pre class="export-pre">${m(JSON.stringify(t.data,null,2))}</pre>
            `:'<p class="panel-desc">Select an MCP action button above to run against the active incident context.</p>'}
      </section>
    </div>
  `}function x(){let e=document.getElementById("app");if(!e)return;let o=We();if(!o){e.innerHTML='<main class="app-shell"><div class="panel">Loading RunbookPilot Incident Command Desk\u2026</div></main>';return}let{workspace:t,incident:a,evaluation:n,topology:c,ledger:u}=o,d=t.mode==="forge-live",r=a.postmortem.published?"Published":n.postmortemSlaBreached?`Breached ${Math.abs(n.postmortemHoursRemaining)}h`:`${n.postmortemHoursRemaining}h left`,b=t.incidents.map(l=>`<option value="${m(l.incidentId)}" ${l.incidentId===a.incidentId?"selected":""}>${m(l.jiraIssueKey)} \xB7 ${m(l.severity)} \xB7 ${m(l.serviceName)}</option>`).join(""),i="";s.activeTab==="gates"?i=qe(a,n):s.activeTab==="quorum"?i=Qe(a,n,c,u):i=ze(t),e.innerHTML=`
    <main class="app-shell">
      <header class="topbar">
        <div class="brand-group">
          <div class="brand-mark">${Z("file")}</div>
          <div>
            <h1 class="brand-title">RunbookPilot Rovo</h1>
            <p class="brand-subtitle">On-Call Runbook Drift, Postmortem 48h SLA &amp; Rollback Verification Desk</p>
          </div>
        </div>
        <div class="header-controls">
          <select class="incident-select" id="incident-selector" aria-label="Select incident">
            ${b}
          </select>
          <span class="runtime-pill">
            <span class="status-dot ${d?"dot-live":"dot-demo"}"></span>
            <span>${d?"Forge Jira Live":"Standalone Preview"}</span>
          </span>
        </div>
      </header>

      <div class="tab-bar">
        <nav class="tabs" aria-label="Workspace views">
          <button type="button" class="tab-btn ${s.activeTab==="gates"?"active":""}" data-tab="gates">
            ${Z("shield")}<span>Readiness &amp; Playbook Sim</span>
          </button>
          <button type="button" class="tab-btn ${s.activeTab==="quorum"?"active":""}" data-tab="quorum">
            ${Z("users")}<span>Teamwork Graph &amp; Quorum</span>
          </button>
          <button type="button" class="tab-btn ${s.activeTab==="radar"?"active":""}" data-tab="radar">
            ${Z("activity")}<span>SLA Radar &amp; Rovo MCP</span>
          </button>
        </nav>
        <div class="context-meta">
          <span class="tag mono">${m(a.jiraIssueKey)}</span>
          <span class="tag tag-amber mono">DRIFT +${a.runbook.daysSinceVerified}d</span>
          <span class="tag mono">${m(a.postmortem.pageId)}</span>
          <span class="tag mono">${m(a.serviceGraphNodeId)}</span>
        </div>
      </div>

      <section class="kpi-strip" aria-label="Incident summary metrics">
        <article class="kpi-card">
          <p class="kpi-label">Incident readiness score</p>
          <div class="kpi-value-row">
            <span class="kpi-figure tabular">${n.readinessScore}/100</span>
            <span class="verdict-badge ${Y(n.verdict)}">${X(n.verdict)}</span>
          </div>
          <p class="kpi-sub">${n.blockingReasons.length} blocking gate(s) \xB7 ${m(a.severity)}</p>
        </article>
        <article class="kpi-card">
          <p class="kpi-label">Runbook drift age</p>
          <div class="kpi-value-row">
            <span class="kpi-figure tabular">${a.runbook.daysSinceVerified}d</span>
          </div>
          <p class="kpi-sub">${a.runbook.commitsSinceRunbookUpdate} commits behind ${m(a.runbook.latestDeploymentSha)}</p>
        </article>
        <article class="kpi-card">
          <p class="kpi-label">Postmortem 48h SLA</p>
          <div class="kpi-value-row">
            <span class="kpi-figure tabular">${a.postmortem.hoursElapsed}h</span>
          </div>
          <p class="kpi-sub">${m(r)} \xB7 ${a.postmortem.timelineEventsLogged} timeline events</p>
        </article>
        <article class="kpi-card">
          <p class="kpi-label">Rollback safety dry-run</p>
          <div class="kpi-value-row">
            <span class="kpi-figure tabular">${n.rollbackDryRunPassed?"Pass":"Blocked"}</span>
          </div>
          <p class="kpi-sub">${n.unsafeRollbackFlags.length>0?`Flagged: ${m(n.unsafeRollbackFlags.join(", "))}`:`${a.runbook.steps.length} step(s) checked`}</p>
        </article>
      </section>

      ${i}
    </main>
  `,Je(a)}function Je(e){let o=document.getElementById("incident-selector");o&&o.addEventListener("change",async()=>{s.selectedIncidentId=o.value,s.simInput={},s.simResult=null,s.attestFeedback=null,s.tamperDrillActive=!1,s.tamperedLedger=null,s.exportedText="",s.attesterId=s.workspace?.incidents.find(i=>i.incidentId===o.value)?.incidentCommander.accountId??"usr-ic-hana",x()}),document.querySelectorAll("[data-tab]").forEach(i=>{i.addEventListener("click",()=>{let l=i.dataset.tab;s.activeTab=l,l==="radar"&&!s.mcpResult?Te("audit-runbook-drift"):x()})});let t=async()=>{s.simResult=await $e(e.incidentId,s.simInput),x()},a=document.getElementById("sim-patch-steps");a&&a.addEventListener("input",()=>{s.simInput.patchStaleStepsCount=Number(a.value),t()});let n=document.getElementById("sim-sla-delta");n&&n.addEventListener("input",()=>{s.simInput.slaClockDeltaHours=Number(n.value),t()});let c=(i,l)=>{let y=document.getElementById(i);y&&y.addEventListener("change",()=>{s.simInput[l]=y.checked,t()})};c("sim-verify-today","markRunbookVerifiedToday"),c("sim-publish-pm","publishPostmortemNow"),c("sim-assign-owners","assignMissingActionOwners"),c("sim-sanitize-cmd","sanitizeRollbackCommands"),c("sim-assign-commander","assignIndependentCommander"),document.getElementById("btn-reset-sim")?.addEventListener("click",()=>{s.simInput={},s.simResult=null,x()}),document.getElementById("btn-sim-pass-all")?.addEventListener("click",()=>{s.simInput={markRunbookVerifiedToday:!0,publishPostmortemNow:!0,assignMissingActionOwners:!0,sanitizeRollbackCommands:!0,assignIndependentCommander:!0},t()});let u=document.getElementById("attest-actor");u?.addEventListener("change",()=>{s.attesterId=u.value});let d=document.getElementById("attest-verdict");d?.addEventListener("change",()=>{s.attestVerdict=d.value});let r=document.getElementById("attest-rationale");r?.addEventListener("input",()=>{s.attestRationale=r.value}),document.getElementById("btn-submit-attestation")?.addEventListener("click",async()=>{let l=[e.incidentCommander,e.serviceOwner,e.onCallResponder].find(I=>I.accountId===s.attesterId)??e.incidentCommander,y=await Fe({incidentOrIssueKey:e.incidentId,verdict:s.attestVerdict,attesterId:l.accountId,attesterName:l.displayName,attesterRole:l.roleTitle,rationale:s.attestRationale,postJiraComment:s.attestPostJira});y.ok?(s.attestFeedback={ok:!0,text:`Recorded SHA-256 attestation #${y.ledger[y.ledger.length-1]?.seq??1} by ${l.displayName}.`},s.workspace=await ne(e.incidentId)):s.attestFeedback={ok:!1,text:y.error??"Attestation blocked by governance policy."},x()}),document.getElementById("btn-tamper-drill")?.addEventListener("click",()=>{let i=s.workspace?.ledgers[e.incidentId]??[];s.tamperDrillActive?(s.tamperDrillActive=!1,s.tamperedLedger=null):(s.tamperDrillActive=!0,s.tamperedLedger=Se(i)),x()}),document.getElementById("btn-export-md")?.addEventListener("click",async()=>{let i=await be(e.incidentId);s.exportedFormat="markdown",s.exportedText=i.markdown,x()}),document.getElementById("btn-export-adf")?.addEventListener("click",async()=>{let i=await be(e.incidentId);s.exportedFormat="adf",s.exportedText=JSON.stringify(i.adf,null,2),x()});let b=document.getElementById("sla-filter-select");b?.addEventListener("change",()=>{s.slaFilter=b.value,x()}),document.querySelectorAll("[data-select-incident]").forEach(i=>{i.addEventListener("click",()=>{let l=i.dataset.selectIncident;l&&(s.selectedIncidentId=l,s.activeTab="gates",s.simInput={},s.simResult=null,x())})}),document.querySelectorAll("[data-mcp-run]").forEach(i=>{i.addEventListener("click",()=>{let l=i.dataset.mcpRun;Te(l)})})}async function Te(e){s.mcpTool=e;let o=s.workspace?.incidents.find(n=>n.incidentId===s.selectedIncidentId)??s.workspace?.incidents[0],t=o?.incidentId??"INC-401",a={incidentOrIssueKey:t};e==="simulate-remediation-playbook"?a={incidentOrIssueKey:t,markRunbookVerifiedToday:!0,publishPostmortemNow:!0,assignMissingActionOwners:!0,sanitizeRollbackCommands:!0,assignIndependentCommander:!0}:e==="verify-postmortem-sla"?a={projectOrServiceKey:"INC",maxRecords:10}:e==="record-commander-attestation"&&(a={incidentOrIssueKey:t,verdict:"REVIEW_REQUIRED",attesterId:o?.incidentCommander.accountId??"usr-ic-hana",attesterName:o?.incidentCommander.displayName??"Hana Sato",attesterRole:"Principal Incident Commander",rationale:"Verified runbook remediation checkpoint via Rovo MCP Workbench."}),s.mcpResult=await Ne(e,a),e==="record-commander-attestation"&&s.mcpResult.ok&&(s.workspace=await ne(t)),x()}async function Ze(){s.workspace=await ne(),s.selectedIncidentId=s.workspace.activeIncidentId;let e=s.workspace.incidents.find(o=>o.incidentId===s.selectedIncidentId);e&&(s.attesterId=e.incidentCommander.accountId),x()}Ze();
