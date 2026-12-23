# Build two vector stores: TI and Environment
from langchain_community.vectorstores import FAISS
from langchain_openai import OpenAIEmbeddings
from langchain.text_splitter import RecursiveCharacterTextSplitter

emb = OpenAIEmbeddings()  # or your OSS embeddings
ti_docs = load_ti_documents()       # implement loader
env_docs = load_env_documents()     # CMDB/stack summaries

splitter = RecursiveCharacterTextSplitter(chunk_size=1200, chunk_overlap=150)
ti_store = FAISS.from_texts([d.page_content for d in splitter.split_documents(ti_docs)], emb)
env_store = FAISS.from_texts([d.page_content for d in splitter.split_documents(env_docs)], emb)

def ti_brief(query="Today’s notable threats for our environment"):
    ctx_ti = "\n".join([x.page_content for x in ti_store.similarity_search(query, k=6)])
    ctx_env = "\n".join([x.page_content for x in env_store.similarity_search("Our stack", k=6)])
    prompt = f"Given TI:\n{ctx_ti}\nAnd our environment:\n{ctx_env}\nSummarize in bullets with ATT&CK IDs, CVEs, and concrete mitigations."
    return client.chat.completions.create(
        model=os.getenv("AZURE_OPENAI_DEPLOYMENT"),
        messages=[{"role":"user","content":prompt}],
        temperature=0.1
    ).choices[0].message.content

print(ti_brief())
