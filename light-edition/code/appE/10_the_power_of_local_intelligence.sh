# macOS/Linux
curl -fsSL https://ollama.ai/install.sh | sh

# Verify installation
ollama --version

# Pull your first models
ollama pull llama3.2        # 7B parameter general model
ollama pull codellama       # Code-focused model
ollama pull mixtral         # Larger, more capable model

# Start Ollama server
ollama serve  # Runs on port 11434
