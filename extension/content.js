(() => {
  "use strict";
  if (globalThis.__aiShieldInstalled) return;
  globalThis.__aiShieldInstalled = true;
  let pending = null, serial = 0, replayingFile = null, host = null;
  const FILE_LIMIT = 5 * 1024 * 1024;
  const stop = event => { event.preventDefault(); event.stopImmediatePropagation(); event.stopPropagation(); };

  function ui() {
    if (host) host.remove();
    host = document.createElement("div"); host.id = "ai-shield-host";
    const shadow = host.attachShadow({mode:"closed"});
    const style = document.createElement("style");
    style.textContent = ":host{all:initial;position:fixed;right:20px;top:20px;z-index:2147483647;font:14px/1.65 system-ui,-apple-system,'Segoe UI','Malgun Gothic',sans-serif;color:#191f28;-webkit-font-smoothing:antialiased}*{box-sizing:border-box}section{background:#fff;border:1px solid #e5e8eb;border-top:2px solid #3182f6;border-radius:14px;padding:21px;box-shadow:0 18px 60px #191f281c,0 2px 8px #191f2808;width:410px;max-width:calc(100vw - 40px);max-height:calc(100vh - 40px);overflow:auto}.eyebrow{font-size:10px;font-weight:600;letter-spacing:1.5px;color:#6b7684;margin:0 0 9px}h3{font-size:18px;font-weight:600;letter-spacing:-.7px;line-height:1.4;color:#191f28;margin:0 0 13px}p{font-size:15px;line-height:1.7;margin:8px 0 14px;overflow-wrap:anywhere;color:#6b7684}pre{white-space:pre-wrap;overflow-wrap:anywhere;font:13px/1.75 ui-monospace,Consolas,monospace;background:#f7f9fc;color:#4e5968;border:1px solid #e5e8eb;border-radius:12px;padding:14px;max-height:255px;overflow:auto;margin:16px 0 19px}button{font:600 15px system-ui,'Malgun Gothic',sans-serif;padding:9px 13px;min-height:38px;border:1px solid #d1d6db;border-radius:12px;margin:0 7px 0 0;background:#fff;color:#4e5968;cursor:pointer;transition:background .15s}button:hover{background:#f7f9fc}button.primary{background:#3182f6;color:white;border-color:#3182f6}button.primary:hover{background:#1b64da}button:focus-visible{outline:3px solid #3182f640;outline-offset:3px}";
    const card = document.createElement("section"); card.setAttribute("role","dialog"); card.setAttribute("aria-label","AI Shield 검역 결과");
    card.append(textNode("div","AI SHIELD · INPUT QUARANTINE"));card.firstChild.className="eyebrow";
    shadow.append(style,card); (document.body || document.documentElement).append(host);
    return card;
  }
  function textNode(tag, text) { const node=document.createElement(tag);node.textContent=text;return node; }
  function dismiss() { if(host) host.remove(); host=null; }
  function notice(message) {
    const card=ui();card.append(textNode("h3","AI Shield · 전달 보류"),textNode("p",message));
    const close=textNode("button","닫기"); close.onclick=dismiss; card.append(close);
  }
  function end(job) { if (pending === job) pending=null; job.closed=true; job.observer?.disconnect(); }
  async function message(payload) {
    let timer;
    try {
      return await Promise.race([chrome.runtime.sendMessage(payload), new Promise(resolve => { timer=setTimeout(()=>resolve({ok:false,error:"TIMEOUT"}),17000); })]);
    } catch (_) { return {ok:false,error:"CONNECTION_FAILED"}; }
    finally { clearTimeout(timer); }
  }
  function isEditable(element) {
    if (!(element instanceof HTMLElement)) return false;
    if (element instanceof HTMLTextAreaElement) return !element.readOnly && !element.disabled;
    if (element instanceof HTMLInputElement) return ["text","search","email","url","tel"].includes(element.type) && !element.readOnly && !element.disabled;
    return element.isContentEditable;
  }
  function capture(target) {
    const job={id:++serial,target,closed:false,changed:false,kind:"text"};
    if (target instanceof HTMLInputElement || target instanceof HTMLTextAreaElement) {
      if (target.selectionStart == null) return null;
      Object.assign(job,{value:target.value,start:target.selectionStart,end:target.selectionEnd,direction:target.selectionDirection});
    } else {
      const selection=getSelection();
      if(!selection || selection.rangeCount!==1) return null;
      const range=selection.getRangeAt(0);
      if(!target.contains(range.commonAncestorContainer)) return null;
      job.range=range.cloneRange();job.value=target.textContent;
      job.observer=new MutationObserver(()=>{job.changed=true;});
      job.observer.observe(target,{subtree:true,childList:true,characterData:true});
    }
    return job;
  }
  function valid(job, duringModal=false) {
    if(job.closed || pending!==job || !job.target.isConnected || job.changed) return false;
    const active=document.activeElement;
    const modalFocus=duringModal && active===host;
    if(active!==job.target && !job.target.contains(active) && !modalFocus) return false;
    if(job.range) {
      if(job.target.textContent!==job.value) return false;
      if(modalFocus) return true;
      const sel=getSelection();
      if(!sel || sel.rangeCount!==1) return false;
      const range=sel.getRangeAt(0);
      return range.startContainer===job.range.startContainer && range.startOffset===job.range.startOffset &&
             range.endContainer===job.range.endContainer && range.endOffset===job.range.endOffset;
    }
    return job.target.value===job.value && job.target.selectionStart===job.start && job.target.selectionEnd===job.end;
  }
  function insert(job,text) {
    if(!valid(job,true) || typeof text!=="string") { end(job);notice("입력란이나 선택 영역이 변경되어 결과를 취소했습니다. 다시 붙여넣으세요.");return; }
    job.observer?.disconnect();
    const target=job.target;
    if(job.range) {
      const range=job.range;range.deleteContents();const node=document.createTextNode(text);range.insertNode(node);
      range.setStartAfter(node);range.collapse(true);target.focus();const sel=getSelection();sel.removeAllRanges();sel.addRange(range);
    } else {
      target.setRangeText(text,job.start,job.end,"end");target.focus();
    }
    end(job);dismiss();
    target.dispatchEvent(new InputEvent("input",{bubbles:true,inputType:"insertFromPaste",data:text}));
    target.dispatchEvent(new Event("change",{bubbles:true}));
  }
  function confirm(job,result,commit,isFile=false) {
    const card=ui();card.append(textNode("h3","AI Shield · 위협 발견"));
    const types=[...new Set((result.findings||[]).map(f=>f.threat_type || f.rule_id))].join(", ");
    card.append(textNode("p",types || result.verdict));
    card.append(textNode("pre",isFile ? "검증된 정제 파일만 전달합니다. 원본 파일은 보류되었습니다." : result.sanitized_text || ""));
    const accept=textNode("button",isFile?"정제 파일 전달":"안전한 텍스트로 붙여넣기");accept.className="primary";
    const cancel=textNode("button","취소");
    // Preserve the original selection on mouse use; keyboard users retain a saved range.
    for(const button of [accept,cancel]) button.addEventListener("mousedown",event=>event.preventDefault());
    let done=false;
    accept.onclick=()=>{if(done)return;done=true;commit();};
    cancel.onclick=()=>{if(done)return;done=true;end(job);dismiss();};
    card.append(accept,cancel);
  }

  window.addEventListener("paste", async event => {
    const raw=event.target;
    const target=raw instanceof HTMLElement ? (raw.isContentEditable ? raw.closest('[contenteditable="true"], [contenteditable=""]') || raw : raw) : null;
    // Password fields are never read, copied, or scanned.
    if(!isEditable(target)) return;
    stop(event); // Must happen synchronously before message or any await.
    if(pending) {end(pending);dismiss();}
    const job=capture(target);
    if(!job) return notice("지원하지 않는 선택 범위입니다. 표준 textarea 또는 기본 contenteditable을 사용하세요.");
    pending=job;
    const text=event.clipboardData?.getData("text/plain") || "";
    const html=event.clipboardData?.getData("text/html") || "";
    if(text.length>100000 || html.length>500000) {end(job);return notice("입력 크기 상한을 초과했습니다.");}
    const response=await message({type:"SCAN_PASTE",text,...(html?{html}:{})});
    if(pending!==job || job.closed) return;
    if(!valid(job)) {end(job);return notice("검사 중 포커스 또는 선택 범위가 변경되어 삽입을 취소했습니다.");}
    if(!response?.ok) {end(job);return notice("검사 연결에 실패했습니다 ("+(response?.error || "ERROR")+"). 원문은 전달하지 않았습니다.");}
    const result=response.result;
    if(result.verdict==="ALLOW" && typeof result.sanitized_text==="string") return insert(job,result.sanitized_text);
    if(result.verdict==="SANITIZE" && result.can_sanitize && typeof result.sanitized_text==="string") return confirm(job,result,()=>insert(job,result.sanitized_text));
    end(job);notice("판정 "+result.verdict+" · 자동 전달 및 승인 우회가 금지되었습니다.");
  }, true);

  async function fileEvent(event) {
    const target=event.target;
    if(!(target instanceof HTMLInputElement) || target.type!=="file" || replayingFile===target) return;
    stop(event);
    const files=Array.from(target.files || []);
    target.value=""; // Page handlers see no original File while quarantine is pending.
    if(files.length===0) return;
    if(pending) {end(pending);dismiss();}
    if(files.length!==1 || files[0].size>FILE_LIMIT) return notice("단일 파일, 최대 5 MiB만 지원합니다. 정제본을 다운로드해 다시 선택할 수 있습니다.");
    const job={id:++serial,target,kind:"file",closed:false};pending=job;
    let file=files[0];
    const bytes=new Uint8Array(await file.arrayBuffer());
    let binary="";for(let i=0;i<bytes.length;i+=32768) binary+=String.fromCharCode(...bytes.subarray(i,i+32768));
    const response=await message({type:"SCAN_FILE",filename:file.name,content_base64:btoa(binary)});binary="";
    if(pending!==job || job.closed || !target.isConnected) return;
    if(!response?.ok) {file=null;end(job);return notice("파일 검사 연결 실패 · 원본을 전달하지 않았습니다.");}
    const result=response.result;
    function deliver(clean) {
      if(pending!==job || job.closed || !target.isConnected || target.files.length) {end(job);return notice("파일 선택 상태가 변경되어 전달을 취소했습니다.");}
      try {
        const transfer=new DataTransfer();transfer.items.add(clean);target.files=transfer.files;
        replayingFile=target;end(job);dismiss();
        target.dispatchEvent(new Event("input",{bubbles:true}));target.dispatchEvent(new Event("change",{bubbles:true}));
      } catch (_) {target.value="";end(job);notice("이 업로드 경로는 지원하지 않습니다. 대시보드에서 정제본을 다운로드한 뒤 다시 선택하세요.");}
      finally {replayingFile=null;file=null;}
    }
    if(result.verdict==="ALLOW") return deliver(file);
    if(result.verdict==="SANITIZE" && result.can_sanitize && typeof result.clean_file_base64==="string") {
      let clean;
      try {
        const raw=atob(result.clean_file_base64);
        if(raw.length>FILE_LIMIT) throw new Error();
        clean=new File([Uint8Array.from(raw,ch=>ch.charCodeAt(0))],result.clean_filename || "ai-shield-clean.bin",{type:result.clean_mime_type || "application/octet-stream"});
      } catch (_) {end(job);return notice("정제 파일 응답이 유효하지 않습니다.");}
      file=null;return confirm(job,result,()=>deliver(clean),true);
    }
    file=null;end(job);notice("파일 판정 "+result.verdict+" · 원본 파일이 차단되었습니다.");
  }
  window.addEventListener("input",fileEvent,true);
  window.addEventListener("change",fileEvent,true);
  window.addEventListener("pagehide",()=>{if(pending)end(pending);dismiss();});
})();
