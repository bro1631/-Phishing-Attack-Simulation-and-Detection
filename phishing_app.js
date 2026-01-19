/**
 * Phishing Detection System - Frontend Application
 * Handles UI interactions and API communication
 */

const API_BASE_URL = 'http://localhost:5000/api';

// State management
let currentQuizSession = null;
let currentQuestionIndex = 0;

// Initialize app
document.addEventListener('DOMContentLoaded', () => {
    initializeTabs();
    initializeEmailForm();
    initializeURLForm();
    initializeQuiz();
    loadGuideContent();
});

/**
 * Tab Navigation
 */
function initializeTabs() {
    const tabButtons = document.querySelectorAll('.tab-btn');
    const tabContents = document.querySelectorAll('.tab-content');

    tabButtons.forEach(button => {
        button.addEventListener('click', () => {
            const tabId = button.dataset.tab;

            // Update active states
            tabButtons.forEach(btn => btn.classList.remove('active'));
            tabContents.forEach(content => content.classList.remove('active'));

            button.classList.add('active');
            document.getElementById(`${tabId}-tab`).classList.add('active');
        });
    });
}

/**
 * Email Analyzer
 */
function initializeEmailForm() {
    const form = document.getElementById('email-form');

    form.addEventListener('submit', async (e) => {
        e.preventDefault();

        const emailData = {
            sender: document.getElementById('email-sender').value,
            subject: document.getElementById('email-subject').value,
            body: document.getElementById('email-body').value,
            headers: {
                spf: document.getElementById('spf-status').value,
                dkim: document.getElementById('dkim-status').value,
                dmarc: document.getElementById('dmarc-status').value
            }
        };

        if (!emailData.subject && !emailData.body) {
            showError('email-results', 'Please provide at least a subject or body');
            return;
        }

        await analyzeEmail(emailData);
    });
}

async function analyzeEmail(emailData) {
    const resultsDiv = document.getElementById('email-results');

    // Show loading
    resultsDiv.innerHTML = `
        <div class="placeholder">
            <div class="loading"></div>
            <p>Analyzing email...</p>
        </div>
    `;

    try {
        const response = await fetch(`${API_BASE_URL}/analyze-email`, {
            method: 'POST',
            headers: {
                'Content-Type': 'application/json'
            },
            body: JSON.stringify(emailData)
        });

        const data = await response.json();

        if (data.success) {
            displayEmailResults(data.analysis);
        } else {
            showError('email-results', data.error || 'Analysis failed');
        }
    } catch (error) {
        console.error('Error:', error);
        showError('email-results', 'Failed to connect to API server. Make sure the server is running on port 5000.');
    }
}

function displayEmailResults(analysis) {
    const resultsDiv = document.getElementById('email-results');
    const { threat_level, score, max_score, indicators, recommendations } = analysis;

    const percentage = (score / max_score) * 100;

    resultsDiv.innerHTML = `
        <div class="results-content">
            <div class="results-header">
                <h3>Analysis Results</h3>
                <span class="threat-badge ${threat_level}">${threat_level.toUpperCase()} RISK</span>
            </div>

            <div class="score-section">
                <p class="score-label">Threat Score</p>
                <p class="score-value">${score} / ${max_score}</p>
                <div class="score-bar">
                    <div class="score-fill ${threat_level}" style="width: ${percentage}%"></div>
                </div>
            </div>

            ${indicators.length > 0 ? `
                <div class="indicators-section">
                    <h4>⚠️ Indicators Found</h4>
                    <ul class="indicator-list">
                        ${indicators.map(indicator => `
                            <li class="indicator-item">
                                <span>🚩</span>
                                <span>${indicator}</span>
                            </li>
                        `).join('')}
                    </ul>
                </div>
            ` : `
                <div class="indicators-section">
                    <p style="color: var(--success);">✅ No major phishing indicators detected</p>
                </div>
            `}

            ${recommendations.length > 0 ? `
                <div class="recommendations-section">
                    <h4>💡 Recommendations</h4>
                    <ul class="recommendation-list">
                        ${recommendations.map(rec => `
                            <li class="recommendation-item">
                                <span>→</span>
                                <span>${rec}</span>
                            </li>
                        `).join('')}
                    </ul>
                </div>
            ` : ''}
        </div>
    `;
}

/**
 * URL Checker
 */
function initializeURLForm() {
    const form = document.getElementById('url-form');
    const quickTestButtons = document.querySelectorAll('.btn-quick');

    form.addEventListener('submit', async (e) => {
        e.preventDefault();

        const url = document.getElementById('url-input').value.trim();

        if (!url) {
            showError('url-results', 'Please enter a URL');
            return;
        }

        await analyzeURL(url);
    });

    // Quick test buttons
    quickTestButtons.forEach(button => {
        button.addEventListener('click', () => {
            const url = button.dataset.url;
            document.getElementById('url-input').value = url;
            analyzeURL(url);
        });
    });
}

async function analyzeURL(url) {
    const resultsDiv = document.getElementById('url-results');

    // Show loading
    resultsDiv.innerHTML = `
        <div class="placeholder">
            <div class="loading"></div>
            <p>Analyzing URL...</p>
        </div>
    `;

    try {
        const response = await fetch(`${API_BASE_URL}/analyze-url`, {
            method: 'POST',
            headers: {
                'Content-Type': 'application/json'
            },
            body: JSON.stringify({ url })
        });

        const data = await response.json();

        if (data.success) {
            displayURLResults(data.analysis);
        } else {
            showError('url-results', data.error || 'Analysis failed');
        }
    } catch (error) {
        console.error('Error:', error);
        showError('url-results', 'Failed to connect to API server. Make sure the server is running on port 5000.');
    }
}

function displayURLResults(analysis) {
    const resultsDiv = document.getElementById('url-results');
    const { url, threat_level, score, max_score, indicators, details } = analysis;

    const percentage = (score / max_score) * 100;

    resultsDiv.innerHTML = `
        <div class="results-content">
            <div class="results-header">
                <h3>URL Analysis</h3>
                <span class="threat-badge ${threat_level}">${threat_level.toUpperCase()} RISK</span>
            </div>

            <div class="url-display">
                <p style="word-break: break-all; color: var(--text-secondary); font-size: 0.9rem; margin-bottom: 1rem;">
                    ${url}
                </p>
            </div>

            <div class="score-section">
                <p class="score-label">Threat Score</p>
                <p class="score-value">${score} / ${max_score}</p>
                <div class="score-bar">
                    <div class="score-fill ${threat_level}" style="width: ${percentage}%"></div>
                </div>
            </div>

            ${details ? `
                <div class="url-details">
                    <h4>URL Details</h4>
                    <div style="background: var(--bg-tertiary); padding: 1rem; border-radius: var(--radius-sm); margin-top: 0.5rem;">
                        <p><strong>Protocol:</strong> ${details.protocol || 'N/A'}</p>
                        <p><strong>Domain:</strong> ${details.domain || 'N/A'}</p>
                        <p><strong>SSL/HTTPS:</strong> ${details.has_ssl ? '✅ Yes' : '❌ No'}</p>
                    </div>
                </div>
            ` : ''}

            ${indicators.length > 0 ? `
                <div class="indicators-section">
                    <h4>⚠️ Issues Found</h4>
                    <ul class="indicator-list">
                        ${indicators.map(indicator => `
                            <li class="indicator-item">
                                <span>🚩</span>
                                <span>${indicator}</span>
                            </li>
                        `).join('')}
                    </ul>
                </div>
            ` : `
                <div class="indicators-section">
                    <p style="color: var(--success);">✅ No major issues detected</p>
                </div>
            `}
        </div>
    `;
}

/**
 * Awareness Quiz
 */
function initializeQuiz() {
    const startButton = document.getElementById('start-quiz-btn');

    startButton.addEventListener('click', startQuiz);
}

async function startQuiz() {
    const count = parseInt(document.getElementById('quiz-count').value);
    const difficulty = document.getElementById('quiz-difficulty').value;

    try {
        const response = await fetch(`${API_BASE_URL}/quiz/start`, {
            method: 'POST',
            headers: {
                'Content-Type': 'application/json'
            },
            body: JSON.stringify({ count, difficulty: difficulty || null })
        });

        const data = await response.json();

        if (data.success) {
            currentQuizSession = data;
            currentQuestionIndex = 0;

            // Hide start screen, show question
            document.getElementById('quiz-start').style.display = 'none';
            document.getElementById('quiz-question').style.display = 'block';

            displayQuestion(data.question, data.current_question, data.total_questions);
        } else {
            alert('Failed to start quiz: ' + (data.error || 'Unknown error'));
        }
    } catch (error) {
        console.error('Error:', error);
        alert('Failed to connect to API server. Make sure the server is running on port 5000.');
    }
}

function displayQuestion(question, current, total) {
    const questionDiv = document.getElementById('quiz-question');

    let contentHTML = '';

    if (question.type === 'email') {
        const email = question.email;
        contentHTML = `
            <div class="email-preview">
                <div class="email-header">
                    <div class="email-field"><strong>From:</strong> ${email.from}</div>
                    <div class="email-field"><strong>Subject:</strong> ${email.subject}</div>
                </div>
                <div class="email-body">
                    ${email.body.replace(/\n/g, '<br>')}
                </div>
            </div>
        `;
    } else if (question.type === 'url') {
        contentHTML = `
            <div class="url-preview">
                <p style="font-size: 0.9rem; color: var(--text-secondary); margin-bottom: 1rem;">
                    Examine this URL carefully:
                </p>
                <div style="background: var(--bg-tertiary); padding: 1rem; border-radius: var(--radius-sm); word-break: break-all; font-family: monospace;">
                    ${question.url}
                </div>
            </div>
        `;
    }

    questionDiv.innerHTML = `
        <div class="quiz-card">
            <div class="quiz-header">
                <span class="quiz-progress">Question ${current} of ${total}</span>
                <span class="difficulty-badge" style="color: var(--accent-primary);">
                    ${question.difficulty ? question.difficulty.toUpperCase() : ''}
                </span>
            </div>

            ${contentHTML}

            <div class="quiz-question-text">
                <h3 style="margin: 1.5rem 0 1rem 0;">Is this a phishing attempt?</h3>
            </div>

            <div class="quiz-actions">
                <button class="btn btn-success" onclick="submitQuizAnswer(${question.id}, false)">
                    ✅ Legitimate
                </button>
                <button class="btn btn-danger" onclick="submitQuizAnswer(${question.id}, true)">
                    🚨 Phishing
                </button>
            </div>

            <div id="answer-feedback"></div>
        </div>
    `;
}

async function submitQuizAnswer(questionId, isPhishing) {
    try {
        const response = await fetch(`${API_BASE_URL}/quiz/answer`, {
            method: 'POST',
            headers: {
                'Content-Type': 'application/json'
            },
            body: JSON.stringify({
                session_id: currentQuizSession.session_id,
                question_id: questionId,
                answer: isPhishing
            })
        });

        const data = await response.json();

        if (data.success) {
            displayAnswerFeedback(data.result);

            if (data.completed) {
                // Show final results after a delay
                setTimeout(() => {
                    displayQuizResults(data.statistics);
                }, 3000);
            } else {
                // Show next question after a delay
                setTimeout(() => {
                    displayQuestion(
                        data.next_question,
                        data.current_question,
                        data.total_questions
                    );
                }, 3000);
            }
        }
    } catch (error) {
        console.error('Error:', error);
        alert('Failed to submit answer');
    }
}

function displayAnswerFeedback(result) {
    const feedbackDiv = document.getElementById('answer-feedback');
    const { correct, explanation, red_flags, actual_answer } = result;

    feedbackDiv.innerHTML = `
        <div class="answer-feedback ${correct ? 'correct' : 'incorrect'}">
            <div class="feedback-title">
                ${correct ? '✅ Correct!' : '❌ Incorrect'}
            </div>
            <p><strong>Answer:</strong> ${actual_answer}</p>
            <p style="margin-top: 0.5rem;">${explanation}</p>
            
            ${red_flags && red_flags.length > 0 ? `
                <div style="margin-top: 1rem;">
                    <strong>Red Flags:</strong>
                    <ul class="red-flags-list">
                        ${red_flags.map(flag => `<li>${flag}</li>`).join('')}
                    </ul>
                </div>
            ` : ''}
        </div>
    `;
}

function displayQuizResults(stats) {
    const resultsDiv = document.getElementById('quiz-results');
    const questionDiv = document.getElementById('quiz-question');

    questionDiv.style.display = 'none';
    resultsDiv.style.display = 'block';

    resultsDiv.innerHTML = `
        <div class="results-card">
            <h2>Quiz Complete!</h2>
            
            <div class="results-score">${stats.accuracy}%</div>
            <div class="results-grade">${stats.grade}</div>
            <p style="color: var(--text-secondary); margin-bottom: 2rem;">${stats.message}</p>
            
            <div class="results-stats">
                <div class="stat-card">
                    <div class="stat-value">${stats.total}</div>
                    <div class="stat-label">Total</div>
                </div>
                <div class="stat-card">
                    <div class="stat-value" style="color: var(--success);">${stats.correct}</div>
                    <div class="stat-label">Correct</div>
                </div>
                <div class="stat-card">
                    <div class="stat-value" style="color: var(--danger);">${stats.incorrect}</div>
                    <div class="stat-label">Incorrect</div>
                </div>
            </div>
            
            <button class="btn btn-primary btn-large" onclick="resetQuiz()">
                Take Another Quiz
            </button>
        </div>
    `;
}

function resetQuiz() {
    document.getElementById('quiz-results').style.display = 'none';
    document.getElementById('quiz-start').style.display = 'block';
    currentQuizSession = null;
    currentQuestionIndex = 0;
}

/**
 * Learning Center
 */
async function loadGuideContent() {
    const guideDiv = document.getElementById('guide-content');

    try {
        const response = await fetch(`${API_BASE_URL}/guide`);
        const data = await response.json();

        if (data.success) {
            displayGuide(data.guide);
        }
    } catch (error) {
        console.error('Error loading guide:', error);
        guideDiv.innerHTML = `
            <div class="placeholder">
                <p>Failed to load guide content. Make sure the API server is running.</p>
            </div>
        `;
    }
}

function displayGuide(guide) {
    const guideDiv = document.getElementById('guide-content');

    guideDiv.innerHTML = `
        <div class="guide-section">
            <h3>📧 Email Phishing Indicators</h3>
            <div class="guide-categories">
                ${guide.email_indicators.map(category => `
                    <div class="guide-category">
                        <h4>${category.category}</h4>
                        <ul class="guide-list">
                            ${category.red_flags.map(flag => `<li>${flag}</li>`).join('')}
                        </ul>
                    </div>
                `).join('')}
            </div>
        </div>

        <div class="guide-section">
            <h3>🔗 URL Phishing Indicators</h3>
            <div class="guide-categories">
                ${guide.url_indicators.map(category => `
                    <div class="guide-category">
                        <h4>${category.category}</h4>
                        <ul class="guide-list">
                            ${category.red_flags.map(flag => `<li>${flag}</li>`).join('')}
                        </ul>
                    </div>
                `).join('')}
            </div>
        </div>

        <div class="guide-section">
            <h3>✅ Best Practices</h3>
            <div class="guide-category">
                <ul class="guide-list">
                    ${guide.best_practices.map(practice => `<li>${practice}</li>`).join('')}
                </ul>
            </div>
        </div>
    `;
}

/**
 * Utility Functions
 */
function showError(elementId, message) {
    const element = document.getElementById(elementId);
    element.innerHTML = `
        <div class="placeholder">
            <p style="color: var(--danger);">❌ ${message}</p>
        </div>
    `;
}
