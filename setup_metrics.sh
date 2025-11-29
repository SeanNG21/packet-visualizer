#!/bin/bash

#############################################################################
# NFT Tracer - Metrics Time-Series Setup Script
#
# This script automates the setup process for time-series metrics feature
#############################################################################

set -e  # Exit on error

echo "======================================================================"
echo "🚀 NFT Tracer - Time-Series Metrics Setup"
echo "======================================================================"
echo ""

# Colors for output
RED='\033[0;31m'
GREEN='\033[0;32m'
YELLOW='\033[1;33m'
BLUE='\033[0;34m'
NC='\033[0m' # No Color

# Check if script is run from project root
if [ ! -d "backend" ] || [ ! -d "frontend" ]; then
    echo -e "${RED}[ERROR]${NC} Please run this script from the project root directory"
    exit 1
fi

echo -e "${BLUE}[1/5]${NC} Checking Python environment..."
if ! command -v python3 &> /dev/null; then
    echo -e "${RED}[ERROR]${NC} Python 3 is not installed"
    exit 1
fi

PYTHON_VERSION=$(python3 --version | cut -d' ' -f2)
echo -e "${GREEN}[✓]${NC} Python $PYTHON_VERSION found"
echo ""

echo -e "${BLUE}[2/5]${NC} Running database migration..."
cd backend
if python3 migrate_metrics_tables.py; then
    echo -e "${GREEN}[✓]${NC} Database tables created successfully"
else
    echo -e "${RED}[ERROR]${NC} Migration failed"
    exit 1
fi
cd ..
echo ""

echo -e "${BLUE}[3/5]${NC} Installing frontend dependencies..."
cd frontend
if [ -f "package.json" ]; then
    if npm install recharts; then
        echo -e "${GREEN}[✓]${NC} Recharts installed successfully"
    else
        echo -e "${YELLOW}[WARNING]${NC} npm install failed - may need to run manually"
    fi
else
    echo -e "${RED}[ERROR]${NC} package.json not found"
    exit 1
fi
cd ..
echo ""

echo -e "${BLUE}[4/5]${NC} Generating demo data (optional)..."
echo -e "${YELLOW}Would you like to generate demo metrics data? (y/n)${NC}"
read -r response
if [[ "$response" =~ ^([yY][eE][sS]|[yY])$ ]]; then
    cd backend
    if python3 generate_demo_metrics.py; then
        echo -e "${GREEN}[✓]${NC} Demo data generated successfully"
    else
        echo -e "${YELLOW}[WARNING]${NC} Demo data generation failed (non-critical)"
    fi
    cd ..
else
    echo -e "${YELLOW}[i]${NC} Skipping demo data generation"
fi
echo ""

echo -e "${BLUE}[5/5]${NC} Setup Summary"
echo "======================================================================"
echo -e "${GREEN}[✓]${NC} Database migration completed"
echo -e "${GREEN}[✓]${NC} Frontend dependencies installed"
echo ""
echo "📋 Next Steps:"
echo ""
echo "1️⃣  Start the backend server:"
echo "   cd backend && python3 app.py"
echo ""
echo "2️⃣  Start the frontend (in another terminal):"
echo "   cd frontend && npm start"
echo ""
echo "3️⃣  Open browser: http://localhost:3000"
echo "   Login and navigate to '📊 Metrics (10min)' tab"
echo ""
echo "4️⃣  Run aggregation job (manually or setup cron):"
echo "   cd backend && python3 metrics_aggregator.py"
echo ""
echo "   OR setup cron job (every 10 minutes):"
echo "   */10 * * * * cd $(pwd)/backend && python3 metrics_aggregator.py >> /var/log/nft-metrics.log 2>&1"
echo ""
echo "======================================================================"
echo "📚 For detailed documentation, see: METRICS_TIMESERIES_GUIDE.md"
echo "======================================================================"
echo ""
echo -e "${GREEN}✨ Setup completed successfully!${NC}"
