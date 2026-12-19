import { useEffect, useState, type FormEvent } from "react";
import { Archive, ArchiveRestore, ArrowUpRight, Check, ChevronRight, CircleAlert, Download, Eye, EyeOff, FileSearch, Menu, Fingerprint, Globe, Image as ImageIcon, Info, LoaderCircle, LockKeyhole, Plus, Settings, ShieldAlert, ShieldCheck, Trash2, X } from "lucide-react";

type Evidence = { id:string; kind:string; result:string; relation:string; summary:string; source:string; observed_at:string; limitations:string; claim_ids:string[]; metadata?:Record<string,unknown> };
type Claim = { id:string; text:string; origin:string; status:string };
type Artifact = { id:string; type:string; origin:string; retained:boolean; created_at:string };
type Signal = { id:string; rule_id:string; rule_version:string; category:string; severity:string; explanation:string; evidence_ids:string[] };
type Assessment = { id:string; state:string; explanation:string; rule_version:string; evidence_ids:string[]; signal_ids:string[]; generated_at:string };
type PolicyAction = { action:string; field?:string; from?:string|number|null; to?:string|number|null; reason?:string; ids?:string[]; detail?:string };
type PolicyRecord = { policy_version:string; final_verdict:string|null; final_risk:number|null; floor:number; floor_sources:{rule_id:string;floor:number}[]; actions:PolicyAction[]; display:boolean; citations?:string[] };
type Citation = { label:string; kind:string };
// Fields added by the trust boundary (policy, citations, stamps) are optional:
// verdicts written before it do not carry them.
type AIVerdict = { id:string; model:string; verdict:string; confidence:number|null; summary:string; reasons:string[]; red_flags:string[]; green_flags:string[]; extracted:{claims:string[];contacts:string[];links:string[]}; created_at:string; source_platform:string|null; x_source_check_unavailable:boolean; risk_score:number|null; primary_threat:string|null; next_steps:string[]|null; report:string|null; schema_version?:string|null; prompt_hash?:string|null; policy_version?:string|null; policy?:PolicyRecord|null; model_verdict?:string|null; model_risk_score?:number|null; citations?:Record<string,Citation>|null; structured_output?:boolean|null; superseded_by?:string|null };
type LinkCheck = { id:string; url:string; final_url:string|null; http_status:number|null; title:string; redirects:number; content_type:string; error:string|null; checked_at:string };
type Screenshot = { id:string; mime:string; created_at:string };
type Investigation = { id:string; title:string; created_at:string; run_status:string; assessment_state:string; archived:boolean; artifacts:Artifact[]; claims:Claim[]; evidence:Evidence[]; signals:Signal[]; assessments:Assessment[]; runs:{id:string;status:string;manual_retry_count:number;source_outcomes?:Record<string,string>}[]; screenshots?:Screenshot[]; ai_verdicts?:AIVerdict[]; link_checks?:LinkCheck[] };
type AISettings = { configured:boolean; base_url:string; model:string; api_key:string; xai_configured:boolean; xai_api_key:string };

const API = "/api";
const label = (value:string) => value.replaceAll("_"," ");
const VERDICT_META: Record<string,{title:string;cls:string}> = {
  likely_scam: { title:"NOT LEGIT", cls:"verdict-scam" },
  likely_legit: { title:"LEGIT", cls:"verdict-legit" },
  unclear: { title:"NOT ENOUGH TO CALL", cls:"verdict-unclear" },
};

// A conclusion cites the evidence it rests on as [E1]. Each marker becomes a
// small chip carrying the label of that evidence, so "E2" can be read as
// "the hard signal the rules found" instead of a bare number.
function withCitations(text:string, citations?:Record<string,Citation>|null): React.ReactNode[] {
  return text.split(/(\[E\d{1,3}\])/g).map((part,i) => {
    const id = part.match(/^\[(E\d{1,3})\]$/)?.[1];
    if (!id) return <span key={i}>{part}</span>;
    return <mark key={i} className="cite" title={citations?.[id]?.label || "Evidence provided to the analysis"}>{id}</mark>;
  });
}

function citedLabels(texts:string[], citations?:Record<string,Citation>|null): {id:string;label:string}[] {
  const seen = new Map<string,string>();
  for (const text of texts) for (const id of text.match(/\[E\d{1,3}\]/g) ?? []) {
    const key = id.slice(1, -1);
    if (!seen.has(key)) seen.set(key, citations?.[key]?.label || "Evidence provided to the analysis");
  }
  return [...seen].map(([id,label]) => ({id,label}));
}

// The link record keeps only a link's site address, so "was this opened?"
// is answered by matching that address.
function wasOpened(url:string, checks?:LinkCheck[]): boolean {
  return !!checks?.some(check => url === check.url || url.startsWith(check.url + "/"));
}

// Minimal markdown renderer for the forensic report (headings, bold, bullets,
// numbered items) — built as React nodes, no HTML injection, no dependency.
function renderReport(md:string): React.ReactNode[] {
  const blocks:React.ReactNode[] = [];
  const lines = md.split(/\r?\n/);
  let list:React.ReactNode[] = [];
  let ordered = false;
  const flush = () => { if (list.length) { blocks.push(ordered ? <ol key={blocks.length}>{list}</ol> : <ul key={blocks.length}>{list}</ul>); list = []; } };
  const inline = (s:string) => s.split(/\*\*(.+?)\*\*/g).map((p,i)=> i%2 ? <strong key={i}>{p}</strong> : p);
  for (const raw of lines) {
    const line = raw.trimEnd();
    const heading = line.match(/^#{1,4}\s+(.*)/);
    if (heading) { flush(); ordered = false; blocks.push(<h4 key={blocks.length}>{inline(heading[1])}</h4>); continue; }
    const item = line.match(/^\s*(?:[-*]|\d+\.)\s+(.*)/);
    if (item) { const isOrdered = /^\s*\d+\./.test(line); if (list.length && isOrdered!==ordered) flush(); ordered = isOrdered; list.push(<li key={list.length}>{inline(item[1])}</li>); continue; }
    if (!line.trim()) { flush(); continue; }
    flush(); blocks.push(<p key={blocks.length}>{inline(line)}</p>);
  }
  flush();
  return blocks;
}

export default function App() {
  const [message, setMessage] = useState("");
  const [caseLabel, setCaseLabel] = useState("");
  const [image, setImage] = useState<string|null>(null);
  const [items, setItems] = useState<Investigation[]>([]);
  const [hasMore, setHasMore] = useState(false);
  const [loadingMore, setLoadingMore] = useState(false);
  const [active, setActive] = useState<Investigation|null>(null);
  const [busy, setBusy] = useState(false);
  const [claimText, setClaimText] = useState("");
  const [noteSummary, setNoteSummary] = useState("");
  const [noteSource, setNoteSource] = useState("");
  const [noteRelation, setNoteRelation] = useState("context");
  const [noteClaimIds, setNoteClaimIds] = useState<string[]>([]);
  const [saving, setSaving] = useState(false);
  const [error, setError] = useState("");
  const [showArchived, setShowArchived] = useState(false);
  const [showSettings, setShowSettings] = useState(false);
  const [aiSettings, setAiSettings] = useState<AISettings|null>(null);
  const [settingsDraft, setSettingsDraft] = useState({base_url:"", api_key:"", model:"", xai_api_key:""});
  const [models, setModels] = useState<{id:string;name:string}[]>([]);
  const [settingsStatus, setSettingsStatus] = useState("");
  const [ocrAvailable, setOcrAvailable] = useState(false);
  const [loginPassword, setLoginPassword] = useState("")
  const [drawer, setDrawer] = useState(false);;

  async function refresh(id?:string) {
    try {
      const response = await fetch(id ? API + "/investigations/" + id : `${API}/investigations?offset=0&limit=50&archived=${showArchived}`);
      // Self-hosted: there are no RVI servers. The app on this machine is not answering.
      if (!response.ok) throw new Error("Could not reach the app. Check that it is running, then try again.");
      const data = await response.json();
      if (id) {
        setActive(data);
        setItems(current => current.map(item => item.id === data.id ? data : item));
      } else {
        setItems(data);
        setHasMore(response.headers.get("X-Has-More") === "true");
      }
    } catch (e) { setError(e instanceof Error ? e.message : "Could not load investigations."); }
  }

  async function loadMore() {
    if (!hasMore || loadingMore) return;
    setLoadingMore(true); setError("");
    try {
      const response = await fetch(`${API}/investigations?offset=${items.length}&limit=50&archived=${showArchived}`);
      if (!response.ok) throw new Error("Older investigations could not be loaded.");
      const olderItems = await response.json() as Investigation[];
      setItems(current => [...current, ...olderItems]);
      setHasMore(response.headers.get("X-Has-More") === "true");
    } catch (e) { setError(e instanceof Error ? e.message : "Older investigations could not be loaded."); }
    finally { setLoadingMore(false); }
  }

  async function deleteItem(item:Investigation) {
    if (!window.confirm("Permanently delete \"" + item.title + "\" with its screenshot and verdict?")) return;
    try {
      const response = await fetch(API + "/investigations/" + item.id, {method:"DELETE"});
      if (!response.ok) throw new Error("Could not delete the investigation.");
    } catch (e) { setError(e instanceof Error ? e.message : "Could not delete the investigation."); return; }
    if (active?.id === item.id) setActive(null);
    await refresh();
  }

  async function setArchived(item:Investigation, archived:boolean) {
    try {
      const response = await fetch(`${API}/investigations/${item.id}/archive?archived=${archived}`, {method:"POST"});
      if (!response.ok) throw new Error("Could not update the investigation.");
    } catch (e) { setError(e instanceof Error ? e.message : "Could not update the investigation."); return; }
    if (active?.id === item.id) await refresh(item.id); else await refresh();
  }

  async function loadOcr() {
    try {
      const response = await fetch(API + "/settings/ocr");
      if (response.ok) setOcrAvailable((await response.json()).available);
    } catch { /* informational only */ }
  }

  async function loadSettings() {
    try {
      const response = await fetch(API + "/settings/ai");
      if (!response.ok) throw new Error("Could not load AI settings.");
      const data = await response.json() as AISettings;
      setAiSettings(data);
      setSettingsDraft({base_url:data.base_url, api_key:"", model:data.model, xai_api_key:""});
      if (data.configured) void loadModels();
    } catch (e) { setError(e instanceof Error ? e.message : "Could not load AI settings."); }
  }

  async function loadModels() {
    try {
      const response = await fetch(API + "/settings/ai/models");
      if (!response.ok) return;
      const data = await response.json() as {models:{id:string;name:string}[]; default:string};
      setModels(data.models);
      if (data.default) setSettingsDraft(d => ({...d, model: d.model || data.default}));
    } catch { /* model list is optional */ }
  }

  async function saveSettings(event:FormEvent) {
    event.preventDefault();
    setSettingsStatus("Saving…");
    try {
      const response = await fetch(API + "/settings/ai", {
        method:"PUT", headers:{"Content-Type":"application/json"},
        body:JSON.stringify({base_url:settingsDraft.base_url, api_key:settingsDraft.api_key, model:settingsDraft.model, xai_api_key:settingsDraft.xai_api_key})
      });
      if (!response.ok) { const body = await response.json(); throw new Error(body.detail || "Could not save settings."); }
      setSettingsStatus("Saved.");
      await loadSettings();
    } catch (e) { setSettingsStatus(e instanceof Error ? e.message : "Could not save settings."); }
  }

  useEffect(() => { void refresh(); void loadSettings(); void loadOcr(); }, []);
  useEffect(() => { void refresh(); }, [showArchived]);
  useEffect(() => {
    if (!showSettings) return;
    const handler = (event: KeyboardEvent) => { if (event.key === "Escape") setShowSettings(false); };
    document.addEventListener("keydown", handler);
    return () => document.removeEventListener("keydown", handler);
  }, [showSettings]);
  useEffect(() => {
    if (!active || !["queued","running"].includes(active.run_status)) return;
    const timer = window.setInterval(() => void refresh(active.id), 1500);
    return () => window.clearInterval(timer);
  }, [active?.id, active?.run_status]);
  useEffect(() => { setNoteClaimIds([]); }, [active?.id]);
  // Screenshot intake: paste or drop an image anywhere on the intake view.
  useEffect(() => {
    function readImage(file:File) {
      if (!file.type.startsWith("image/")) { setError("Only image files (screenshots) can be verified."); return; }
      if (file.size > 8*1024*1024) { setError("That image is larger than 8 MB."); return; }
      const reader = new FileReader();
      reader.onload = () => { setImage(reader.result as string); setError(""); };
      reader.readAsDataURL(file);
    }
    function onPaste(event:ClipboardEvent) {
      if (active) return;
      const file = [...(event.clipboardData?.items || [])].find(i => i.type.startsWith("image/"))?.getAsFile();
      if (file) { event.preventDefault(); readImage(file); }
    }
    function onDrop(event:DragEvent) {
      if (active) return;
      const file = event.dataTransfer?.files?.[0];
      if (file) { event.preventDefault(); readImage(file); }
    }
    document.addEventListener("paste", onPaste);
    document.addEventListener("drop", onDrop);
    return () => { document.removeEventListener("paste", onPaste); document.removeEventListener("drop", onDrop); };
  }, [active]);

  async function submit(event:FormEvent) {
    event.preventDefault();
    setBusy(true); setError("");
    try {
      let response:Response;
      if (image) {
        response = await fetch(API + "/investigations/verify", {
          method:"POST", headers:{"Content-Type":"application/json","Idempotency-Key":crypto.randomUUID()},
          body:JSON.stringify({image, text:message, title:caseLabel.trim() || "Recruitment claim review"})
        });
      } else {
        response = await fetch(API + "/investigations", {
          method:"POST", headers:{"Content-Type":"application/json","Idempotency-Key":crypto.randomUUID()},
          body:JSON.stringify({message, title:caseLabel.trim() || "Recruitment message review"})
        });
      }
      if (!response.ok) {
        // An error from the edge is an HTML page, not the API's JSON.
        let detail: unknown = "";
        try { detail = (await response.json()).detail; } catch { /* not JSON */ }
        const reason = typeof detail === "string" ? detail : Array.isArray(detail) ? detail[0]?.msg : "";
        throw new Error(reason || "Could not create the investigation. Check that the app is running, then try again.");
      }
      const result = await response.json() as Investigation;
      setMessage(""); setCaseLabel(""); setImage(null); setActive(result); await refresh();
    } catch (e) { setError(e instanceof Error ? e.message : "Could not create the investigation."); }
    finally { setBusy(false); }
  }

  async function remove() {
      if (!active) return;
      if (!window.confirm("Permanently delete this investigation, its screenshot, and its verdict from the local database?")) return;
    try {
        const response = await fetch(API + "/investigations/" + active.id, {method:"DELETE"});
      if (!response.ok) throw new Error("The investigation could not be deleted.");
    } catch (e) {
      setError(e instanceof Error ? e.message : "The investigation could not be deleted.");
      return;
    }
    setActive(null); await refresh();
  }

  async function exportInvestigation() {
    if (!active) return;
    try {
      const response = await fetch(API + "/investigations/" + active.id + "/export");
      if (!response.ok) throw new Error("The investigation could not be exported.");
      const url = URL.createObjectURL(await response.blob());
      const link = document.createElement("a");
      link.href = url;
      link.download = "investigation-" + active.id.slice(0, 8) + ".json";
      link.click();
      window.setTimeout(() => URL.revokeObjectURL(url), 1000);
    } catch (e) {
      setError(e instanceof Error ? e.message : "The investigation could not be exported.");
    }
  }

  async function addClaim(event:FormEvent) {
    event.preventDefault();
    if (!active) return;
    setSaving(true); setError("");
    try {
      const response = await fetch(`${API}/investigations/${active.id}/claims`, {
        method:"POST", headers:{"Content-Type":"application/json"}, body:JSON.stringify({text:claimText})
      });
      if (!response.ok) throw new Error("The claim could not be saved.");
      setClaimText(""); await refresh(active.id);
    } catch (e) { setError(e instanceof Error ? e.message : "The claim could not be saved."); }
    finally { setSaving(false); }
  }

  async function addNote(event:FormEvent) {
    event.preventDefault();
    if (!active) return;
    setSaving(true); setError("");
    try {
      const response = await fetch(`${API}/investigations/${active.id}/evidence`, {
        method:"POST", headers:{"Content-Type":"application/json"},
        body:JSON.stringify({summary:noteSummary,source_label:noteSource,relation:noteRelation,claim_ids:noteClaimIds})
      });
      if (!response.ok) throw new Error("The note could not be saved.");
      setNoteSummary(""); setNoteSource(""); setNoteClaimIds([]); setNoteRelation("context");
      await refresh(active.id);
    } catch (e) { setError(e instanceof Error ? e.message : "The note could not be saved."); }
    finally { setSaving(false); }
  }

  async function retryRun() {
    if (!active) return;
    setSaving(true); setError("");
    try {
      const response = await fetch(`${API}/investigations/${active.id}/retry`, {method:"POST"});
      if (!response.ok) {
        const body = await response.json();
        throw new Error(body.detail || "The verification could not be restarted.");
      }
      const retried = await response.json() as Investigation;
      setActive(retried);
      setItems(current => current.map(item => item.id === retried.id ? retried : item));
    } catch (e) { setError(e instanceof Error ? e.message : "The verification could not be restarted."); }
    finally { setSaving(false); }
  }

  async function reverdict() {
    if (!active) return;
    setSaving(true); setError("");
    try {
      const response = await fetch(`${API}/investigations/${active.id}/reverdict`, {method:"POST"});
      if (!response.ok) {
        const body = await response.json();
        throw new Error(body.detail || "The verdict could not be updated.");
      }
      const updated = await response.json() as Investigation;
      setActive(updated);
      setItems(current => current.map(item => item.id === updated.id ? updated : item));
    } catch (e) { setError(e instanceof Error ? e.message : "The verdict could not be updated."); }
    finally { setSaving(false); }
  }

  const done = active?.run_status === "succeeded";
  const failed = active?.run_status === "failed";
  const retriesExhausted = (active?.runs.at(-1)?.manual_retry_count ?? 0) >= 2;
  const concerns = active?.assessment_state === "concerns";
  const isAiRun = !!active?.artifacts.some(a=>a.type==="screenshot");
  const verdict = active?.ai_verdicts?.at(-1);
  const verdictMeta = verdict ? VERDICT_META[verdict.verdict] : null;
  const aiFailed = failed && active?.artifacts.some(a=>a.type==="screenshot");
  const lastOutcomes = active?.runs.at(-1)?.source_outcomes as Record<string,string>|undefined;
  const aiOutcomeNote = lastOutcomes?.ai_verification;
  const assessmentExplanation = active?.assessments.at(-1)?.explanation;
  const linkChecks = active?.link_checks ?? [];
  // What RVI's policy layer changed after the model's recommendation. The
  // notice is stored once, as evidence, and shown above the report.
  const policyActions = verdict?.policy?.actions ?? [];
  const policyNotice = active?.evidence.filter(ev=>ev.kind==="policy_adjustment").at(-1)?.summary ?? "";
  // The banner already says "policy adjustment", so the text under it starts after that prefix.
  const policyNote = policyNotice.replace(/^RVI policy adjustment:\s*/, "");
  const verdictOverridden = policyActions.some(action=>action.action==="downgrade_verdict");
  // A hard signal recorded after this verdict was written (a claim added
  // later). It is kept as written; it is not shown as the case's verdict.
  const verdictSuperseded = !!verdict?.superseded_by;
  // The report opens with the same notice; do not print it twice.
  const lead = "**"+policyNotice+"**";
  const report = verdict?.report && policyNote && verdict.report.startsWith(lead) ? verdict.report.slice(lead.length).replace(/^\s+/, "") : verdict?.report ?? null;
  // The reasons and flags are listed beside the report only when the report is
  // not the verdict's own account: there is no report, or policy held it back.
  const showFlags = !verdictSuperseded && (!report || verdictOverridden);
  // Why a finished case has no verdict, in the case's own words. A run that
  // succeeded cannot be retried, so each note also says how to get a verdict.
  const stageOutcome = lastOutcomes?.ai_text_verification ?? lastOutcomes?.ai_verification ?? lastOutcomes?.ocr_local ?? "";
  const unusedOutput = active?.evidence.find(ev=>ev.kind==="model_output_rejected"||ev.kind==="model_output_discarded");
  const rulesOnlyPass = !!lastOutcomes && Object.keys(lastOutcomes).every(key=>key==="local_text_rules");
  const verdictMissingNote = !verdict && done ? (
    unusedOutput ? unusedOutput.summary+" The rules result below stands on its own."
    : rulesOnlyPass ? "No verdict was produced: this pass re-ran the local rules only. A text case cannot be re-read by the model after its first run, because the message you submitted is not kept. Start a new investigation for a verdict."
    : /^(failed:|provider call failed:)/.test(stageOutcome) ? "No verdict was produced: the model provider call failed ("+stageOutcome.replace(/^(failed:|provider call failed:)\s*/,"")+"). The rules result below stands on its own. Start a new investigation to try the model again."
    : stageOutcome.startsWith("skipped") ? "No verdict was produced: no API key is configured, so only the local rules ran. Add a key in AI settings, then start a new investigation."
    : stageOutcome.startsWith("succeeded - no API key configured") ? "No verdict was produced: no API key is configured, so the screenshot was read locally and only the rules ran. Add a key in AI settings, then start a new investigation."
    : ""
  ) : "";




  const accountBlock = <div className="sidebar-bottom"><div className="local-chip"><LockKeyhole size={14}/> LOCAL INSTANCE</div><p>No account. No telemetry.<br/>You control your investigation data.</p><div className="sidebar-actions">
<button className="settings-button" onClick={()=>{setShowSettings(true); void loadSettings();}}><Settings size={13}/> AI settings</button>
</div><span className="version">{aiSettings?.configured ? "AI CONNECTED · V1.0" : "PRIVATE BY DESIGN · V1.0"}</span></div>
  const caseList = <>
      <div className="list-tabs" role="tablist" aria-label="Investigation list filter">
        <button role="tab" aria-selected={!showArchived} className={"list-tab"+(!showArchived?" active":"")} onClick={()=>setShowArchived(false)}>Recent</button>
        <button role="tab" aria-selected={showArchived} className={"list-tab"+(showArchived?" active":"")} onClick={()=>setShowArchived(true)}><Archive size={11}/> Archived</button>
      </div>
      <div className="history">{items.map(item => <div key={item.id} role="button" tabIndex={0} className={"history-item"+(active?.id===item.id?" selected":"")} onClick={() => void refresh(item.id)} onKeyDown={e=>{if(e.key==="Enter"||e.key===" "){e.preventDefault();void refresh(item.id);}}}><span className="history-dot"/><span className="history-title">{item.title}</span><span className="history-state">{item.run_status==="succeeded"?(item.ai_verdicts?.length?"VERDICT":"COMPLETE"):item.run_status==="failed"?"FAILED":item.run_status.toUpperCase()}</span><span className="history-actions"><button title={item.archived?"Unarchive":"Archive"} aria-label={item.archived?"Unarchive investigation":"Archive investigation"} onClick={e=>{e.stopPropagation(); void setArchived(item, !item.archived);}}>{item.archived?<ArchiveRestore size={12}/>:<Archive size={12}/>}</button><button title="Delete permanently" aria-label="Delete investigation" onClick={e=>{e.stopPropagation(); void deleteItem(item);}}><Trash2 size={12}/></button></span></div>)}</div>
      {hasMore&&<button className="load-more-button" onClick={()=>void loadMore()} disabled={loadingMore}>{loadingMore?<><LoaderCircle className="spin" size={13}/> Loading</>:"Load older cases"}</button>}
    </>;
  return <>
  <div className="app-shell">
    <a className="skip-link" href="#main-content">Skip to main content</a>
    <aside className="sidebar">
      <div className="side-top"><button className="menu-btn" onClick={()=>setDrawer(true)} aria-label="Open case list"><Menu size={18}/></button><div className="brand"><div className="brand-mark"><Fingerprint size={21}/></div><div><strong>RVI</strong><span>RECRUITMENT VERIFICATION &amp; INTELLIGENCE</span></div></div></div>
      <button className="new-button" onClick={() => {setActive(null); setError("");}}><Plus size={17}/> New investigation</button>
      <div className="side-label">{showArchived?"ARCHIVED CASES":"RECENT INVESTIGATIONS"} <span>{items.length}{hasMore?"+":""}</span></div>
      {caseList}
      {accountBlock}
    </aside>
    {drawer && <div className="drawer-backdrop" onClick={()=>setDrawer(false)}><aside className="drawer" onClick={e=>{const t=e.target as HTMLElement; if(t.closest(".history-item")) setDrawer(false);}}><div className="drawer-head"><strong>YOUR CASES</strong><button className="drawer-close" onClick={()=>setDrawer(false)} aria-label="Close case list"><X size={16}/></button></div>{caseList}{accountBlock}</aside></div>}
    <main className="main-area" id="main-content" tabIndex={-1}>
      <header className="topbar"><div><span className="breadcrumb">INVESTIGATION DESK</span><ChevronRight size={14}/><span>{active ? "CASE FILE" : "NEW REVIEW"}</span></div><div className="local-status"><i/> OFFLINE-FIRST MODE</div></header>
      <section className="content">
        {!active ? <div className="new-view">
          <div className="eyebrow"><span/> RECRUITMENT VERIFICATION SYSTEM</div>
          <h1>Is this offer <em>real?</em></h1>
          <p className="intro">Paste a screenshot of the recruiter’s message — a tweet, a chat, an offer letter. The System reads it, runs the verification, and gives you a verdict: legit, not legit, or not enough to call it.</p>
          <button className="new-button mobile-new" onClick={()=>{setActive(null); setError("");}}><Plus size={17}/> New investigation</button>
          <div className="privacy-note"><LockKeyhole size={17}/><div><strong>How this works.</strong><span>Your screenshot is saved in the local case file and sent to the provider configured in AI settings — that is how verification works. Links in the message are opened from this machine to see where they lead, each once per case; a check keeps the site's address, the page title, and how the check came out. The verdict comes with its full reasoning.</span></div><Check size={17}/></div>
          <form onSubmit={submit} className="intake">
            <label htmlFor="case-label">CASE LABEL <span className="optional-label">OPTIONAL</span></label>
            <input id="case-label" type="text" value={caseLabel} onChange={e=>setCaseLabel(e.target.value)} maxLength={100} placeholder="e.g. Remote analyst role · October" autoComplete="off" aria-describedby="case-label-hint" />
            <p className="case-label-hint" id="case-label-hint">This label is saved with the investigation. Avoid names, phone numbers, or other sensitive details.</p>
            <label htmlFor="drop-zone">RECRUITMENT CLAIM <span className="optional-label">SCREENSHOT OR TEXT</span></label>
            <div id="drop-zone" className={"drop-zone"+(image?" has-image":"")} onClick={()=>document.getElementById("file-input")?.click()} role="button" tabIndex={0} onKeyDown={e=>{if(e.key==="Enter"||e.key===" "){e.preventDefault();document.getElementById("file-input")?.click();}}} aria-label="Add a screenshot to verify">
              {image ? <><img src={image} alt="Screenshot to verify" className="drop-preview"/><button type="button" className="remove-image" aria-label="Remove screenshot" onClick={e=>{e.stopPropagation();setImage(null);}}><X size={14}/></button></> : <><ImageIcon size={22}/><span>Drop a screenshot here, paste it (Ctrl+V), or click to choose a file</span><small>PNG · JPG · WEBP up to 8 MB</small></>}
            </div>
            <input id="file-input" type="file" accept="image/*" style={{display:"none"}} onChange={e=>{const f=e.target.files?.[0]; if(f){const r=new FileReader(); r.onload=()=>setImage(r.result as string); r.readAsDataURL(f);} e.target.value="";}} />
            <label htmlFor="message">MESSAGE TEXT <span className="optional-label">OPTIONAL WITH SCREENSHOT</span></label>
            <textarea id="message" value={message} onChange={e=>setMessage(e.target.value)} maxLength={12000} placeholder={image?"Anything else the AI should know about this claim (optional)…\n\nOr paste the claim as text instead of a screenshot.":"Paste the message you received…\n\nYou can remove names, phone numbers, or anything personal first."} required={!image} />
            <div className="form-foot"><span>{message.length.toLocaleString()} / 12,000 characters</span><button disabled={busy||(!image&&message.trim().length<12)}>{busy?<><LoaderCircle className="spin" size={16}/> Verifying</>:<>{image?"Verify claim":"Verify message"} <ArrowUpRight size={16}/></>}</button></div>
            <div className="form-disclaimer"><ShieldAlert size={14}/> Never include passwords, verification codes, or full financial details.</div>
            {error && <div className="error-box" role="alert">{error}</div>}
          <div className="below-copy"><span>HOW THE VERDICT WORKS</span><div><span><Check size={14}/> The System reads the claim and its context</span><span><Check size={14}/> Scam patterns and legitimacy signals are weighed</span><span><Check size={14}/> Fixed checks run first and can hold a verdict back, never clear it</span><span><Check size={14}/> Every verdict shows its reasons</span></div></div>
          <p className="not-verdict">A verdict is a strong first read, not a guarantee. Check the reasoning it gives you.</p>
          {!aiSettings?.configured && ocrAvailable && <p className="not-verdict">No AI key configured: screenshots are still read locally with offline OCR and pattern analysis — add a key in AI settings for a full verdict.</p>}
          </form>
        </div> : <div className="case-view">
          <button className="back-link" onClick={()=>setActive(null)}>← All investigations</button>
          <div className="case-heading"><div><div className="eyebrow"><span/> CASE FILE · {active.id.slice(0,8).toUpperCase()}</div><h1>{active.title}</h1><p>Created {new Date(active.created_at).toLocaleString()} · {active.screenshots?.length ? "screenshot evidence" : "pasted text"} · {active.artifacts.filter(a=>a.type==="screenshot").length ? "image retained in case" : "raw text not retained"}{active.archived?" · ARCHIVED":""}</p></div><div className="case-actions"><button className="archive-button" onClick={()=>void setArchived(active, !active.archived)} title={active.archived?"Unarchive investigation":"Archive investigation"} aria-label={active.archived?"Unarchive investigation":"Archive investigation"}>{active.archived?<ArchiveRestore size={15}/>:<Archive size={15}/>}</button><button className="delete-button" onClick={()=>void remove()} title="Delete investigation" aria-label="Delete investigation"><Trash2 size={17}/></button></div></div>
          {verdict && verdictMeta ? <div className={"verdict-panel "+(verdictSuperseded?"verdict-stale":verdictMeta.cls)} aria-live="polite">
            <div className="verdict-badge">{verdictSuperseded?"NO CURRENT VERDICT":verdictMeta.title}{verdictSuperseded?<span className="verdict-confidence">superseded by a hard signal recorded later</span>:verdictOverridden?<span className="verdict-confidence">held back by RVI policy</span>:verdict.confidence!==null&&<span className="verdict-confidence">{verdict.confidence}% confidence</span>}</div>
            <div className="verdict-body" tabIndex={0}>
              {verdictSuperseded&&<div className="policy-note"><ShieldAlert size={14}/><div><strong>THIS VERDICT NO LONGER STANDS</strong><p>A hard signal was recorded after it was written. RVI does not call a case LEGIT, or score it below that signal's floor, while a hard signal is present. Update the verdict below to re-assess the case with everything on it now.</p></div></div>}
              {policyNote&&!verdictSuperseded&&<div className="policy-note"><ShieldAlert size={14}/><div><strong>RVI POLICY ADJUSTMENT</strong><p>{policyNote}</p></div></div>}
              {report ? <>
                {!verdictSuperseded&&verdict.risk_score!==null&&verdict.risk_score!==undefined&&<div className="risk-line">RISK SCORE {verdict.risk_score}%{verdict.primary_threat?` · PRIMARY THREAT: ${verdict.primary_threat.toUpperCase()}`:""}</div>}
                {verdictSuperseded
                  // A hard signal arrived after this was written. It stays on
                  // the case, folded away, and is not presented as the verdict.
                  ? <details className="model-report"><summary>The report as written, before the hard signal was recorded — not the current verdict</summary><div className="report">{renderReport(report)}</div></details>
                  : verdictOverridden
                  // The model's report was written for a verdict RVI did not accept.
                  // It stays on the case, folded away, so the override can be checked.
                  ? <details className="model-report"><summary>The model's full report, written before the adjustment — not accepted as final</summary><div className="report">{renderReport(report)}</div></details>
                  : <div className="report">{renderReport(report)}</div>}
              </> : verdictSuperseded ? null : <p className="verdict-summary">{verdict.summary}</p>}
              {verdict.x_source_check_unavailable&&<div className="limits"><CircleAlert size={14}/> X (Twitter)-source check unavailable — this verdict ran without access to X (the fallback AI cannot read X). Double-check the post and account yourself.</div>}
              {showFlags&&(verdict.reasons??[]).length>0&&<div className="flag-group"><strong>WHY THIS VERDICT</strong><ul>{verdict.reasons.map((r,i)=><li key={"r"+i}><Info size={12}/> <span>{withCitations(r, verdict.citations)}</span></li>)}</ul></div>}
              {showFlags&&verdict.red_flags.length>0&&<div className="flag-group"><strong>RED FLAGS</strong><ul>{verdict.red_flags.map((f,i)=><li key={i}><CircleAlert size={12}/> <span>{withCitations(f, verdict.citations)}</span></li>)}</ul></div>}
              {showFlags&&verdict.green_flags.length>0&&<div className="flag-group"><strong>WHAT SUPPORTS IT</strong><ul>{verdict.green_flags.map((f,i)=><li key={i}><Check size={12}/> <span>{withCitations(f, verdict.citations)}</span></li>)}</ul></div>}
              {showFlags&&verdictOverridden&&!!verdict.next_steps?.length&&<div className="flag-group"><strong>RECOMMENDED NEXT STEPS</strong><ul>{verdict.next_steps.map((step,i)=><li key={"s"+i}><ShieldCheck size={12}/> <span>{step}</span></li>)}</ul></div>}
              {showFlags&&citedLabels([...(verdict.reasons??[]),...verdict.red_flags,...verdict.green_flags], verdict.citations).length>0&&<p className="cite-legend">EVIDENCE CITED · {citedLabels([...(verdict.reasons??[]),...verdict.red_flags,...verdict.green_flags], verdict.citations).map(item=><span key={item.id}><b>{item.id}</b> {item.label} · </span>)}</p>}
            </div>
          </div> : null}
          {!verdict && <div className={"assessment "+(concerns||failed?"warning":done?"incomplete":"neutral")} aria-live="polite">{concerns||failed?<CircleAlert size={20}/>:done?<FileSearch size={20}/>:<LoaderCircle size={20} className="spin"/>}<div><strong>{active.run_status==="queued"?(isAiRun?"Verification queued":"Checks queued"):active.run_status==="running"?(isAiRun?"The System is reading the claim":"Review in progress"):failed?(isAiRun?"Verification could not complete":"Checks could not complete"):concerns?"Indicators need attention":"Insufficient evidence"}</strong>{verdictMissingNote&&<span className="verdict-missing">{verdictMissingNote}</span>}<span>{aiFailed ? "Add your API key in AI settings, then retry. " + (aiOutcomeNote&&aiOutcomeNote!=="succeeded"&&aiOutcomeNote!=="queue unavailable"&&aiOutcomeNote!=="unexpected task failure" ? aiOutcomeNote : "") : !verdict && (assessmentExplanation || (failed?"The worker could not complete this run. No assessment was produced.":done?"No external sources were checked. This result does not establish that the opportunity is legitimate.":"Verification is running. Results will appear as they complete."))}</span></div><span className="status-badge">{active.run_status.toUpperCase()}</span>{failed&&!retriesExhausted&&<button className="retry-button" onClick={()=>void retryRun()} disabled={saving}>Retry verification</button>}{failed&&retriesExhausted&&<span className="status-badge">Retry limit reached · Start a new investigation to try again.</span>}</div>}
          {active.screenshots && active.screenshots.length>0 && <div className="section-head"><div><span className="section-icon"><ImageIcon size={16}/></span><div><strong>SCREENSHOT EVIDENCE</strong><small>The image saved with this case</small></div></div></div>}
          {active.screenshots && active.screenshots.length>0 && <div className="screenshot-strip">{active.screenshots.map(s=><a key={s.id} href={API+"/screenshots/"+s.id+"/image"} target="_blank" rel="noreferrer"><img src={API+"/screenshots/"+s.id+"/image"} alt="Screenshot attached to this case"/></a>)}</div>}
          {verdict && (verdict.extracted.claims.length>0||verdict.extracted.contacts.length>0||verdict.extracted.links.length>0) && <>
          <div className="section-head"><div><span className="section-icon"><FileSearch size={16}/></span><div><strong>WHAT THE AI EXTRACTED</strong><small>{active.screenshots?.length?"Read from your screenshot":"Read from your message"} — shown for you to double-check</small></div></div></div>
          <div className="claim-list">{verdict.extracted.claims.map((c,i)=><div className="claim" key={"c"+i}><span className="claim-dot"/><span>{c}</span></div>)}
            {verdict.extracted.contacts.map((c,i)=><div className="claim" key={"k"+i}><span className="claim-dot"/><span>{c}</span><span className="claim-state">CONTACT</span></div>)}
            {verdict.extracted.links.map((c,i)=><div className="claim" key={"l"+i}><span className="claim-dot"/><span>{c}</span><span className="claim-state">LINK{wasOpened(c, linkChecks)?" · OPENED":" · NOT OPENED"}</span></div>)}
          </div>
          {verdict.extracted.links.some(link=>!wasOpened(link, linkChecks))&&<p className="link-note">RVI opens the links it finds in what you submit, up to five per run. A link marked NOT OPENED was not among them: it may be written in a form RVI did not recognise, sit beyond the limit, or come from the model rather than your message.</p>}
          </>}
          {linkChecks.length>0 && <>
          <div className="section-head"><div><span className="section-icon"><Globe size={16}/></span><div><strong>LINK CHECKS</strong><small>What happened when each link was opened from this machine. A check keeps the site's address, the page title, and the outcome; a page title is untrusted content.</small></div></div><span>{linkChecks.length} LINK{linkChecks.length>1?"S":""}</span></div>
          <div className="claim-list">{linkChecks.map(lc=>{
            // A page that answers is an observation, not a good sign: it gets a
            // neutral mark, never a reassuring one.
            const answered = !lc.error && (lc.http_status ?? 500) < 400;
            const state = lc.error ? "NOT CHECKED · "+lc.error.slice(0,90) : (lc.redirects>0 ? `${lc.http_status} · ${lc.redirects} REDIRECT${lc.redirects>1?"S":""}` : `${lc.http_status}`);
            return <div className="claim link-check" key={lc.id}>
              <span className={"link-status "+(answered?"neutral":"warn")}/>
              <span className="link-body"><strong>{lc.title || lc.url}</strong><small>{lc.final_url && lc.final_url!==lc.url ? lc.url+" → "+lc.final_url : lc.url}</small></span>
              <span className="claim-state">{state}</span>
            </div>;
          })}</div>
          <p className="link-note">Opened from this machine: public addresses only, connection pinned to the validated address, redirects re-validated (max 3), 512 KB cap, nothing executed, no cookies or credentials sent. A page that answers is not evidence that an offer is genuine, and a fetch that fails is not evidence of fraud.</p>
          </>}
          {done&&verdict&&<div className="reverdict-row"><button className="retry-button reverdict-button" onClick={()=>void reverdict()} disabled={saving}>Update verdict</button><span>Weighs what is on the case now, including claims and links added since. It cannot undo a hard signal.</span></div>}
          <div className="section-head"><div><span className="section-icon"><FileSearch size={16}/></span><div><strong>OBSERVATIONS</strong><small>Each item includes what it does and does not establish</small></div></div><span>{active.evidence.length} ITEMS</span></div>
          {active.evidence.length ? <div className="evidence-list">{active.evidence.map(ev=><article key={ev.id} className={"evidence-card "+(ev.result==="concern_indicator"?"concern":"")}><div className="evidence-icon">{ev.result==="concern_indicator"?<ShieldAlert size={18}/>:<FileSearch size={18}/>}</div><div className="evidence-body"><div className="evidence-top"><strong>{label(ev.kind)}</strong><span className={"result "+ev.result}>{label(ev.result)}{ev.result==="user_recorded"?` · ${label(ev.relation)}`:""}</span></div><p>{ev.summary}</p><div className="source-line">SOURCE · {ev.source} <span>·</span> {new Date(ev.observed_at).toLocaleString()}</div>{ev.result==="user_recorded"&&<div className="user-note-tag">USER-RECORDED · NOT INDEPENDENTLY CHECKED</div>}<div className="limits"><CircleAlert size={14}/>{ev.limitations}</div></div></article>)}</div>:failed?<div className="empty-evidence">No observations were completed for this run.</div>:done?<div className="empty-evidence">No observations were generated. That is not proof of legitimacy.</div>:null}
          <div className="section-head claims-head"><div><span className="section-icon"><ShieldAlert size={16}/></span><div><strong>DERIVED SIGNALS</strong><small>Rule outputs linked to the observation that produced them</small></div></div><span>{active.signals.length} ITEMS</span></div>
          {active.signals.length ? <div className="claim-list">{active.signals.map(signal=><div className="claim" key={signal.id}><span className="claim-dot"/><span><strong>{label(signal.category)}</strong> — {signal.explanation}</span><span className="claim-state">{signal.severity==="hard"?"HARD SIGNAL":"ADVISORY"} · RULE {signal.rule_version}</span></div>)}</div>:<div className="empty-evidence">No configured text-pattern signals were produced.</div>}
          <div className="section-head claims-head"><div><span className="section-icon"><Fingerprint size={16}/></span><div><strong>CLAIMS TO VERIFY</strong><small>These are extracted from the input, not independently confirmed</small></div></div><span>{active.claims.length} ITEMS</span></div>
          {active.claims.length ? <div className="claim-list">{active.claims.map(claim=>{
            const notes=active.evidence.filter(ev=>ev.result==="user_recorded"&&ev.claim_ids.includes(claim.id));
            const supports=notes.some(ev=>ev.relation==="supports"), contradicts=notes.some(ev=>ev.relation==="contradicts");
            const noteLabel=supports&&contradicts?"CONFLICTING USER NOTES":supports?"USER NOTE · SUPPORT":contradicts?"USER NOTE · CONTRADICT":notes.some(ev=>ev.relation==="unknown")?"USER NOTE · UNRESOLVED":"";
            return <div className="claim" key={claim.id}><span className="claim-dot"/><span>{claim.text}</span><span className="claim-state">{claim.origin==="parsed_candidate"?"EXTRACTED CANDIDATE":"USER ASSERTION"}{noteLabel&&<> · {noteLabel}</>}</span></div>;
          })}</div>:<div className="empty-evidence">No candidate claims have been extracted or added yet.</div>}
          <div className="entry-panels">
            <form className="entry-panel" onSubmit={addClaim}>
              <strong>Add a claim to verify</strong>
              <p>Record something the recruiter, employer, or message says. It remains an unresolved claim until you assess it.</p>
              <label className="field-label" htmlFor="claim-text">CLAIM</label>
              <input id="claim-text" value={claimText} onChange={e=>setClaimText(e.target.value)} minLength={5} maxLength={1000} placeholder="e.g. The role is listed on the employer's careers page" required />
              <button disabled={saving||claimText.trim().length<5}>Add claim</button>
            </form>
            <form className="entry-panel" onSubmit={addNote}>
              <strong>Record an observation</strong>
              <p>Write what you observed and where. No source is opened or independently checked by this app.</p>
              <label className="field-label" htmlFor="note-source">SOURCE LABEL</label>
              <input id="note-source" value={noteSource} onChange={e=>setNoteSource(e.target.value)} minLength={2} maxLength={100} placeholder="Where you checked (source label)" required />
              <label className="field-label" htmlFor="note-summary">WHAT YOU OBSERVED</label>
              <textarea id="note-summary" value={noteSummary} onChange={e=>setNoteSummary(e.target.value)} minLength={5} maxLength={2000} placeholder="Describe what you observed" required />
              <label className="field-label" htmlFor="note-relation">RELATION TO SELECTED CLAIMS</label>
              <select id="note-relation" value={noteRelation} onChange={e=>setNoteRelation(e.target.value)}><option value="context">Context only</option><option value="supports">Appears to support</option><option value="contradicts">Appears to contradict</option><option value="unknown">Does not resolve</option></select>
              {active.claims.length>0&&<fieldset className="claim-picker"><legend>Link to claims (optional)</legend>{active.claims.map(claim=><label key={claim.id}><input type="checkbox" checked={noteClaimIds.includes(claim.id)} onChange={e=>setNoteClaimIds(ids=>e.target.checked?[...ids,claim.id]:ids.filter(id=>id!==claim.id))}/><span>{claim.text}</span></label>)}</fieldset>}
              <button disabled={saving||noteSummary.trim().length<5||noteSource.trim().length<2}>Save user note</button>
            </form>
          </div>
          <div className="next-step"><div className="next-icon"><ShieldCheck size={20}/></div><div><span>INDEPENDENT NEXT STEP</span><p>Find the employer’s official careers page yourself, then contact them using contact details published there. A real company name or convincing message does not authenticate the sender.</p></div></div>
          <div className="footer-case"><span>LOCAL CASE FILE · VERDICTS BY YOUR CONFIGURED AI</span><div><button onClick={()=>void exportInvestigation()}><Download size={12}/> Export JSON</button><button onClick={()=>void remove()}>Delete this investigation</button></div></div>
          {error && <div className="error-box" role="alert">{error}</div>}
        </div>}
      </section>
    </main>
    {showSettings && <div className="modal-backdrop" onClick={()=>setShowSettings(false)}>
      <div className="modal" role="dialog" aria-modal="true" aria-label="AI settings" onClick={e=>e.stopPropagation()}>
        <div className="modal-head"><strong>AI settings</strong><button className="modal-close" onClick={()=>setShowSettings(false)} aria-label="Close settings"><X size={16}/></button></div>
        <form onSubmit={saveSettings} className="settings-form">
          <p className="settings-explain">Verification runs through <a href="https://openrouter.ai" target="_blank" rel="noreferrer">OpenRouter</a> (or any OpenAI-compatible endpoint). Your key is stored only in this app’s local settings file on this machine — never in the database, exports, or logs. Screenshots you submit for verification are sent to the provider you configure here; that is how the AI reads them.</p>
          <label className="field-label" htmlFor="ai-base">API BASE URL</label>
          <input id="ai-base" autoFocus value={settingsDraft.base_url} onChange={e=>setSettingsDraft(d=>({...d,base_url:e.target.value}))} placeholder="https://openrouter.ai/api/v1" />
          <label className="field-label" htmlFor="ai-key">API KEY {aiSettings?.configured&&<span className="optional-label">CURRENT: {aiSettings.api_key}</span>}</label>
          <input id="ai-key" type="password" value={settingsDraft.api_key} onChange={e=>setSettingsDraft(d=>({...d,api_key:e.target.value}))} placeholder={aiSettings?.configured?"Leave empty to keep the saved key":"sk-or-v1-…"} autoComplete="off" />
          <label className="field-label" htmlFor="ai-model">MODEL</label>
          <input id="ai-model" value={settingsDraft.model} onChange={e=>setSettingsDraft(d=>({...d,model:e.target.value}))} placeholder="z-ai/glm-4.5v" list="model-options" />
          <datalist id="model-options">{models.map(m=><option key={m.id} value={m.id}>{m.name}</option>)}</datalist>
          <label className="field-label" htmlFor="ai-xai-key">XAI (GROK) API KEY — OPTIONAL {aiSettings?.xai_configured&&<span className="optional-label">CURRENT: {aiSettings.xai_api_key}</span>}</label>
          <input id="ai-xai-key" type="password" value={settingsDraft.xai_api_key} onChange={e=>setSettingsDraft(d=>({...d,xai_api_key:e.target.value}))} placeholder={aiSettings?.xai_configured?"Leave empty to keep the saved key":"xai-… (X/Twitter claims are routed to Grok)"} autoComplete="off" />
          <p className="settings-hint">Claims detected as X/Twitter posts or links are verified by Grok, which can read X directly. Without this key they run on the default model and show an "X-source check unavailable" note.</p>
          <button type="button" className="settings-secondary" onClick={()=>void loadModels()} disabled={!aiSettings?.configured}>{models.length?"Reload vision models":"Load vision models"}</button>
          {models.length>0&&<p className="settings-hint">{models.length} image-capable models available on your endpoint.</p>}
          <div className="settings-foot"><span className="settings-status">{settingsStatus}</span><button disabled={settingsStatus==="Saving…"}>Save settings</button></div>
        </form>
      </div>
    </div>}
  </div>
  </>;
}
