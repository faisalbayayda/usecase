import json
import streamlit as st
from engine import Case, TEMPLATES, fields_from_text, suggest_mapping, generate, troubleshooting
import storage
from ai import ask

st.set_page_config(page_title="SIEM Use Case Copilot", page_icon="🛡️", layout="wide")
st.sidebar.title("🛡️ SIEM Copilot")
st.sidebar.caption("Detection engineering · Splunk ES")
page=st.sidebar.radio("Workspace",["Build use case","Troubleshooting","Customer profiles","Use case library"])
st.sidebar.divider()
st.sidebar.success("Local workspace")
st.sidebar.caption("No Splunk connection. AI is optional and never invoked automatically.")
st.session_state.setdefault("plan",None)
st.session_state.setdefault("step",0)
st.session_state.setdefault("notes",[])
st.session_state.setdefault("ai_draft","")

def bullets(items):
    for item in items: st.markdown("- "+item)

def render_plan(p):
    st.subheader(p["logic"])
    a,b,c=st.columns(3)
    a.metric("Mapped roles",sum(row["Input field"]!="Not supplied" for row in p["mapping"]))
    b.metric("Missing required",len(p["missing"]))
    c.metric("Test scenarios",len(p["tests"]))
    if p["missing"]: st.error("Missing required fields: "+", ".join(p["missing"]))
    tabs=st.tabs(["SPL","CIM mapping","Deployment","Testing & MITRE","Review"])
    with tabs[0]:
        st.caption("Search & Reporting · test using a bounded historical range")
        if p["query"]:
            st.code(p["query"],language="sql")
            with st.expander("Scheduled detection SPL"):
                st.code(p["scheduled_query"],language="sql")
        else: st.warning("No validated template SPL available. Resolve missing fields or use the optional AI draft.")
        st.code(p["base"]+"\n| fieldsummary",language="sql")
    with tabs[1]:
        st.dataframe(p["mapping"],hide_index=True,width="stretch")
        st.info("Query-local aliases are not permanent CIM normalization. Validate the Splunk TA and data model.")
    with tabs[2]:
        for i,t in enumerate(p["deploy"],1): st.markdown(f"**{i}.** {t}")
    with tabs[3]:
        for i,t in enumerate(p["tests"]): st.checkbox(t,key=f"test_{st.session_state.get('revision',0)}_{i}")
        st.markdown("**MITRE ATT&CK candidates**"); bullets(p["mitre"])
    with tabs[4]: bullets(p["warnings"])
    st.divider()
    left,right=st.columns(2)
    if left.button("Save use case locally",type="primary"):
        storage.save_case(p["case"]["description"],p); st.toast("Saved locally.")
    right.download_button("Export plan (JSON)",json.dumps(p,ensure_ascii=False,indent=2),file_name="usecase-plan.json",mime="application/json")

if page=="Build use case":
    st.title("Build a detection")
    st.caption("Define the signal, verify your fields, then generate a deployment and validation plan.")
    profiles=storage.profiles()
    profile=st.selectbox("Customer profile",["Demo / manual"]+list(profiles),key="profile_choice")
    preset=profiles.get(profile,{"index":"windows","sourcetype":"XmlWinEventLog:Security","source":"Windows Active Directory","fields":"_time, user, src_ip, EventCode, host, index, sourcetype","es_version":"ES 8.x"})
    with st.container(border=True):
        description=st.text_area("Use case description","Detect multiple failed logins followed by a successful login",key="desc")
        template=st.selectbox("Detection template",list(TEMPLATES),help="Select the actual logic; free text is sent only to optional AI.")
        l,r=st.columns(2)
        source=l.text_input("Log source",preset.get("source",""),key=f"source_{profile}")
        es=r.selectbox("Splunk ES version",["ES 8.x","ES 7.x or earlier"],index=0 if preset.get("es_version","ES 8.x")=="ES 8.x" else 1,key=f"es_{profile}")
        index=l.text_input("Exact Splunk index",preset.get("index",""),key=f"index_{profile}")
        sourcetype=r.text_input("Sourcetype (optional)",preset.get("sourcetype",""),key=f"stype_{profile}")
        raw=st.text_area("Available field names (comma, space or newline separated)",preset.get("fields",""),key=f"fields_{profile}")
        fields=fields_from_text(raw)
        choices=[""]+fields
        guessed=suggest_mapping(fields)
        st.markdown("**Confirm field mapping**")
        cols=st.columns(4)
        mapping={k:col.selectbox(k,choices,index=choices.index(v),key=f"map_{profile}_{k}_{raw}",format_func=lambda v:v or "Not available") for (k,v),col in zip(guessed.items(),cols)}
        l,r=st.columns(2)
        threshold=l.number_input("Failed attempt threshold",1,100,5)
        window=r.number_input("Correlation window (minutes)",1,60,10)
        if st.button("Generate plan",type="primary",width="stretch"):
            try:
                st.session_state.plan=generate(Case(description,source,index,sourcetype,fields,template,mapping,threshold,window,es,profile))
                st.session_state.step=0; st.session_state.notes=[]; st.session_state.ai_draft=""
                st.session_state.revision=st.session_state.get("revision",0)+1
            except ValueError as e: st.session_state.plan=None; st.error(str(e))
    p=st.session_state.plan
    if p:
        render_plan(p)
        with st.expander("Optional AI analysis"):
            st.caption("The deterministic template above works without AI. AI output is an unverified draft.")
            provider=st.selectbox("Provider",["Ollama","OpenAI"])
            model=st.text_input("Model installed / enabled in your account",placeholder="e.g. llama3.2",key=f"model_{provider}")
            allow=False; key=""
            if provider=="OpenAI":
                st.warning("OpenAI sends the use case, field names, index and draft to an external API. Use only approved, sanitized data. API charges may apply.")
                allow=st.checkbox("I have approval to send this case to OpenAI.")
                key=st.text_input("API key (session only; or OPENAI_API_KEY environment variable)",type="password")
            if st.button("Request AI draft",disabled=provider=="OpenAI" and not allow):
                st.session_state.ai_draft=""
                try:
                    with st.spinner("Generating draft…"):
                        st.session_state.ai_draft=ask(provider,model,p["case"],p,allow,key)
                except Exception as e:
                    st.error("AI request failed ("+type(e).__name__+"). Check model, service status, credentials and connectivity.")
            if st.session_state.ai_draft:
                st.markdown(st.session_state.ai_draft)
                st.download_button("Export AI draft",st.session_state.ai_draft,"ai-draft.md")
elif page=="Troubleshooting":
    st.title("Interactive troubleshooting")
    p=st.session_state.plan
    if not p: st.info("Generate or load a use case first.")
    else:
        step=st.session_state.step
        st.caption(p["case"]["description"])
        if step>=6: st.success("Checklist complete. Review your recorded evidence; this does not prove the detection is production-ready.")
        else:
            st.progress(step/6,text=f"Step {step+1} of 6")
            title,query,remedy=troubleshooting(p,step)
            st.subheader(title); st.code(query,language="sql")
            status=st.radio("What happened in Splunk?",["Expected results / verified","No results or missing fields","Error / unexpected results"],key=f"status_{step}")
            st.text_area("Record a sanitized result or observation",key=f"note_{step}")
            if status!="Expected results / verified":
                st.warning(remedy)
                st.caption("Fix the issue, re-run the SPL, or regenerate the case with corrected mapping. Do not advance until verified.")
            if st.button("Record result and continue",type="primary",disabled=status!="Expected results / verified"):
                st.session_state.notes.append({"step":title,"status":status,"note":st.session_state[f"note_{step}"]})
                st.session_state.step+=1; st.rerun()
            if status!="Expected results / verified" and st.button("Record blocker / stay here"):
                st.session_state.notes.append({"step":title,"status":status,"note":st.session_state[f"note_{step}"]}); st.toast("Blocker recorded.")
        if st.session_state.notes:
            st.dataframe(st.session_state.notes,hide_index=True)
            st.download_button("Export troubleshooting notes",json.dumps(st.session_state.notes,indent=2),"troubleshooting.json")
        if st.button("Restart checklist"):
            st.session_state.step=0; st.session_state.notes=[]; st.rerun()
elif page=="Customer profiles":
    st.title("Customer profiles")
    st.caption("Stored on this device only. Use aliases instead of real customer names; SQLite is not encrypted.")
    existing=storage.profiles()
    selected=st.selectbox("Edit profile",["New profile"]+list(existing))
    preset=existing.get(selected,{})
    with st.form("profile_"+selected):
        name=st.text_input("Profile name / alias",selected if selected!="New profile" else "")
        source=st.text_input("Log source",preset.get("source","Windows Active Directory"))
        index=st.text_input("Index",preset.get("index","windows"))
        sourcetype=st.text_input("Sourcetype",preset.get("sourcetype","XmlWinEventLog:Security"))
        fields=st.text_area("Field names",preset.get("fields","_time, user, src_ip, EventCode, host, index, sourcetype"))
        es_version=st.selectbox("ES version",["ES 8.x","ES 7.x or earlier"],index=0 if preset.get("es_version","ES 8.x")=="ES 8.x" else 1)
        if st.form_submit_button("Save profile",type="primary"):
            try: storage.save_profile(name,dict(source=source,index=index,sourcetype=sourcetype,fields=fields,es_version=es_version)); st.success("Saved. Available in Build use case.")
            except ValueError as e: st.error(str(e))
    if existing:
        st.markdown("**Saved profiles**")
        st.dataframe([{"Name":n,"Index":v["index"],"Source":v["source"]} for n,v in existing.items()],hide_index=True)
        if selected!="New profile":
            confirm=st.checkbox("Confirm local profile deletion")
            if st.button("Delete selected profile",disabled=not confirm):
                storage.delete_profile(selected); st.rerun()
else:
    st.title("Use case library")
    entries=storage.cases()
    if not entries: st.info("Save a generated use case to start your library.")
    else:
        selected=st.selectbox("Saved use case",entries,format_func=lambda x:f"#{x[0]} · {x[1]} · {x[3]}")
        st.caption("Loading a plan replaces the current working plan.")
        if st.button("Load into workspace",type="primary"):
            st.session_state.plan=selected[2]; st.session_state.step=0; st.session_state.notes=[]; st.session_state.ai_draft=""; st.session_state.revision=st.session_state.get("revision",0)+1; st.success("Loaded. Open Build use case or Troubleshooting.")
        st.json({"logic":selected[2]["logic"],"customer":selected[2]["case"]["customer"],"missing":selected[2]["missing"]})
        st.download_button("Export selected plan",json.dumps(selected[2],ensure_ascii=False,indent=2),"usecase-plan.json")
        confirm=st.checkbox("Confirm local case deletion")
        if st.button("Delete selected case",disabled=not confirm):
            storage.delete_case(selected[0]); st.rerun()
