document.addEventListener('DOMContentLoaded', () => {

    // Request browser notification permission
    if ("Notification" in window) {
        Notification.requestPermission();
    }

    // Dynamically determine the API base URL
    const getApiBaseUrl = () => {
        // If the page is being served from a backend server, use that server's IP/domain
        const currentHost = window.location.hostname;
        const currentPort = window.location.port || (window.location.protocol === 'https:' ? 443 : 80);
        
        // If we're on localhost:8000 (frontend dev server), the backend is on localhost:5000
        if (currentHost === 'localhost' && currentPort === '8000') {
            return 'http://localhost:5000';
        }
        
        // Otherwise, try to reach backend on port 5000 of the same host
        return `http://${currentHost}:5000`;
    };

    const API_BASE_URL = getApiBaseUrl();

    const dropZone = document.getElementById('drop-zone');
    const fileUpload = document.getElementById('file-upload');
    const fileInfo = document.getElementById('file-info');
    const fileNameDisplay = document.getElementById('file-name');
    const removeFileBtn = document.getElementById('remove-file');
    const analyzeBtn = document.getElementById('analyze-btn');
    
    const loadingState = document.getElementById('loading-state');
    const initialState = document.getElementById('initial-state');
    const resultsContent = document.getElementById('results-content');
    
    let currentFile = null;
    let chartInstance = null;
    let currentDataType = 'network';  // Track data type for chart rendering

    // Drag and Drop
    dropZone.addEventListener('dragover', (e) => {
        e.preventDefault();
        dropZone.classList.add('dragover');
    });

    dropZone.addEventListener('dragleave', () => {
        dropZone.classList.remove('dragover');
    });

    dropZone.addEventListener('drop', (e) => {
        e.preventDefault();
        dropZone.classList.remove('dragover');
        if (e.dataTransfer.files.length) {
            handleFile(e.dataTransfer.files[0]);
        }
    });

    // File Input
    fileUpload.addEventListener('change', (e) => {
        if (e.target.files.length) {
            handleFile(e.target.files[0]);
        }
    });

    removeFileBtn.addEventListener('click', () => {
        currentFile = null;
        fileUpload.value = '';
        fileInfo.classList.add('hidden');
        dropZone.style.display = 'block';
        analyzeBtn.disabled = true;
    });

    function handleFile(file) {
        const allowedExtensions = ['.csv', '.txt', '.log'];
        const fileExt = file.name.toLowerCase().substring(file.name.lastIndexOf('.'));
        
        if (!allowedExtensions.includes(fileExt)) {
            alert('Please upload a CSV, TXT, or LOG file.');
            return;
        }

        currentFile = file;
        fileNameDisplay.textContent = file.name;
        dropZone.style.display = 'none';
        fileInfo.classList.remove('hidden');
        analyzeBtn.disabled = false;
    }

    // Analyze Action
    analyzeBtn.addEventListener('click', async () => {

        if (!currentFile) return;

        analyzeBtn.disabled = true;
        initialState.classList.add('hidden');
        resultsContent.classList.add('hidden');
        loadingState.classList.remove('hidden');

        const formData = new FormData();
        formData.append('file', currentFile);

        try {

            const response = await fetch(`${API_BASE_URL}/api/predict`, {
                method: 'POST',
                body: formData
            });

            if (!response.ok) {
                const err = await response.json();
                throw new Error(err.error || 'Server error occurred');
            }

            const data = await response.json();

            renderResults(data);

        } catch (error) {

            alert(`Analysis Failed: ${error.message}`);
            analyzeBtn.disabled = false;
            loadingState.classList.add('hidden');
            initialState.classList.remove('hidden');

        }

    });

    function renderResults(data) {

        loadingState.classList.add('hidden');
        resultsContent.classList.remove('hidden');
        analyzeBtn.disabled = false;

        const summary = data.summary;
        const total = data.total_analyzed;
        
        // Check if this is honeypot analysis
        const isHoneypot = data.message && data.message.includes('Honeypot');
        const isGenericLog = data.message && data.message.includes('Generic log');
        
        // Update global data type for chart
        if (isHoneypot) {
            currentDataType = 'honeypot';
        } else if (isGenericLog) {
            currentDataType = 'generic';
        } else {
            currentDataType = 'network';
        }
        
        let safeCount = 0;
        let threatCount = 0;
        let categoryCount = 0;

        const attackList = [];

        if (isHoneypot) {
            // Handle honeypot results
            threatCount = data.threats_detected || 0;
            safeCount = total - threatCount;
            categoryCount = data.attack_types ? data.attack_types.length : 0;
            
            // Convert summary to attack list format
            Object.entries(summary).forEach(([label, count]) => {
                attackList.push({ label, count });
            });
        } else if (isGenericLog) {
            // Handle generic log results
            threatCount = data.threats_detected || 0;
            safeCount = total - threatCount;
            categoryCount = data.attack_types ? data.attack_types.length : 0;
            
            // Convert summary to attack list format
            Object.entries(summary).forEach(([label, count]) => {
                attackList.push({ label, count });
            });
        } else {
            // Handle network flow results
            Object.entries(summary).forEach(([label, count]) => {
                if (label === 'BENIGN') {
                    safeCount += count;
                } else {
                    threatCount += count;
                    categoryCount += 1;
                    attackList.push({ label, count });
                }
            });
        }

        const threatRatio = total ? ((threatCount / total) * 100).toFixed(1) : '0.0';
        const riskLevel = threatCount === 0 ? 'Low' : threatCount < 10 ? 'Medium' : 'High';

        document.getElementById('total-analyzed').textContent = total.toLocaleString();
        document.getElementById('benign-flows').textContent = safeCount.toLocaleString();
        
        const threatsDetectedEl = document.getElementById('threats-detected');
        validateCounterAnimation(threatsDetectedEl, threatCount);

        const statusCard = document.getElementById('overall-status');
        const statusText = document.getElementById('status-text');
        const insightText = document.getElementById('insight-text');
        const attackListEl = document.getElementById('attack-list');

        statusCard.classList.remove('safe', 'danger');
        attackListEl.innerHTML = '';

        if (threatCount > 0) {
            statusCard.classList.add('danger');
            statusText.textContent = 'Threats Active';
            let dataType = 'network traffic';
            if (isHoneypot) dataType = 'honeypot login attempts';
            if (isGenericLog) dataType = 'log entries';
            insightText.textContent = `Detected ${categoryCount} unique anomaly type${categoryCount !== 1 ? 's' : ''}. ${threatRatio}% of analyzed ${dataType} flagged as suspicious. Prioritize investigation of the top threats below.`;

            attackList
                .sort((a, b) => b.count - a.count)
                .slice(0, 6)
                .forEach((item) => {
                    const li = document.createElement('li');
                    li.innerHTML = `<span>${item.label}</span><strong>${item.count}</strong>`;
                    attackListEl.appendChild(li);
                });

        } else {
            statusCard.classList.add('safe');
            statusText.textContent = 'System Secure';
            let dataType = 'network traffic';
            if (isHoneypot) dataType = 'honeypot systems';
            if (isGenericLog) dataType = 'log files';
            insightText.textContent = `No anomalies were detected in the uploaded data. Continue monitoring and validate ${dataType} sources as part of routine security operations.`;
            attackListEl.innerHTML = `<li>No anomalies identified. ${dataType.charAt(0).toUpperCase() + dataType.slice(1)} appear healthy.</li>`;
        }

        renderChart(summary);

    }

    function validateCounterAnimation(element, finalValue) {

        let current = 0;
        const duration = 1500;
        const increment = finalValue / (duration / 16);

        const timer = setInterval(() => {

            current += increment;

            if (current >= finalValue) {
                element.textContent = finalValue.toLocaleString();
                clearInterval(timer);
            } else {
                element.textContent = Math.floor(current).toLocaleString();
            }

        }, 16);

    }

    function renderChart(summaryData) {

        const ctx = document.getElementById('resultsChart').getContext('2d');
        
        const labels = Object.keys(summaryData);
        const data = Object.values(summaryData);

        const backgroundColors = labels.map(label => {
            if (label === 'BENIGN') return 'rgba(16,185,129,0.8)';
            if (currentDataType === 'honeypot' && label === 'Brute Force') return 'rgba(239,68,68,0.8)';
            if (currentDataType === 'honeypot' && label === 'Dictionary Attack') return 'rgba(245,158,11,0.8)';
            if (currentDataType === 'generic' && label === 'Authentication Failure') return 'rgba(239,68,68,0.8)';
            if (currentDataType === 'generic' && label === 'Suspicious Activity') return 'rgba(245,158,11,0.8)';
            return `hsla(${Math.floor(Math.random()*60)+340},80%,60%,0.8)`;
        });

        if (chartInstance) {
            chartInstance.destroy();
        }

        Chart.defaults.color = '#94a3b8';
        Chart.defaults.font.family = "'Inter', sans-serif";

        chartInstance = new Chart(ctx, {

            type: 'doughnut',

            data: {
                labels: labels,
                datasets: [{
                    data: data,
                    backgroundColor: backgroundColors,
                    borderWidth: 0,
                    hoverOffset: 10
                }]
            },

            options: {
                responsive: true,
                maintainAspectRatio: false,
                plugins: {
                    legend: {
                        position: 'right',
                        labels: { padding: 20, usePointStyle: true }
                    }
                },
                cutout: '70%',
                animation: { animateScale: true, animateRotate: true }
            }

        });

    }

});