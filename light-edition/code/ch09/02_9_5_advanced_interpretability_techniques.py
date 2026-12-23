import torch
from captum.attr import IntegratedGradients
from transformers import AutoTokenizer, AutoModelForSequenceClassification

model_name = "your-org/phishing-bert"
tok = AutoTokenizer.from_pretrained(model_name)
model = AutoModelForSequenceClassification.from_pretrained(model_name).eval()

text = "Please verify your account at https://secure-paypaI.com urgently."
inputs = tok(text, return_tensors="pt")
ig = IntegratedGradients(lambda x: model(**x).logits[:, 1].softmax(dim=-1))

# Captum's token attribution helper (pseudo)
attributions = ig.attribute(inputs, n_steps=32)
# Map attributions back to tokens for heatmap visualization
