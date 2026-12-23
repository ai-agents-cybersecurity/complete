# Create project directory
mkdir security-agent-tutorial
cd security-agent-tutorial

# Set up virtual environment
python3 -m venv venv
source venv/bin/activate  # Windows: venv\Scripts\activate

# Install dependencies
pip install asyncio aiohttp pandas numpy scikit-learn pydantic
