"""
Flask API Server for Phishing Detection System
Provides REST endpoints for email/URL analysis and quiz functionality
"""

from flask import Flask, request, jsonify
from flask_cors import CORS
from phishing_detector import PhishingDetector
from phishing_simulator import PhishingSimulator
import json

app = Flask(__name__)
CORS(app)  # Enable CORS for frontend access

# Initialize detection and simulation engines
detector = PhishingDetector()
simulator = PhishingSimulator()

# Store user quiz sessions (in production, use a database)
user_sessions = {}


@app.route('/api/health', methods=['GET'])
def health_check():
    """Health check endpoint"""
    return jsonify({
        'status': 'healthy',
        'message': 'Phishing Detection API is running'
    })


@app.route('/api/analyze-email', methods=['POST'])
def analyze_email():
    """
    Analyze email for phishing indicators
    
    Request body:
    {
        "subject": "Email subject",
        "body": "Email body content",
        "sender": "sender@example.com",
        "headers": {
            "spf": "pass/fail",
            "dkim": "pass/fail",
            "dmarc": "pass/fail"
        }
    }
    """
    try:
        data = request.get_json()
        
        if not data:
            return jsonify({'error': 'No data provided'}), 400
        
        # Validate required fields
        if 'subject' not in data and 'body' not in data:
            return jsonify({'error': 'Either subject or body is required'}), 400
        
        # Analyze email
        results = detector.analyze_email(data)
        
        return jsonify({
            'success': True,
            'analysis': results
        })
        
    except Exception as e:
        return jsonify({
            'success': False,
            'error': str(e)
        }), 500


@app.route('/api/analyze-url', methods=['POST'])
def analyze_url():
    """
    Analyze URL for phishing indicators
    
    Request body:
    {
        "url": "https://example.com/path"
    }
    """
    try:
        data = request.get_json()
        
        if not data or 'url' not in data:
            return jsonify({'error': 'URL is required'}), 400
        
        url = data['url']
        
        # Analyze URL
        results = detector.analyze_url(url)
        
        return jsonify({
            'success': True,
            'analysis': results
        })
        
    except Exception as e:
        return jsonify({
            'success': False,
            'error': str(e)
        }), 500


@app.route('/api/quiz/start', methods=['POST'])
def start_quiz():
    """
    Start a new quiz session
    
    Request body:
    {
        "count": 5,
        "difficulty": "medium"  // optional
    }
    """
    try:
        data = request.get_json() or {}
        
        count = data.get('count', 5)
        difficulty = data.get('difficulty', None)
        
        # Get random questions
        questions = simulator.get_random_quiz(count=count, difficulty=difficulty)
        
        # Create session ID
        import uuid
        session_id = str(uuid.uuid4())
        
        # Store session
        user_sessions[session_id] = {
            'questions': questions,
            'answers': [],
            'current_index': 0
        }
        
        # Return first question (without answer)
        first_question = questions[0].copy()
        first_question.pop('is_phishing', None)
        first_question.pop('explanation', None)
        
        return jsonify({
            'success': True,
            'session_id': session_id,
            'total_questions': len(questions),
            'current_question': 1,
            'question': first_question
        })
        
    except Exception as e:
        return jsonify({
            'success': False,
            'error': str(e)
        }), 500


@app.route('/api/quiz/answer', methods=['POST'])
def submit_answer():
    """
    Submit answer for current question
    
    Request body:
    {
        "session_id": "uuid",
        "question_id": 1,
        "answer": true  // true for phishing, false for legitimate
    }
    """
    try:
        data = request.get_json()
        
        if not data:
            return jsonify({'error': 'No data provided'}), 400
        
        session_id = data.get('session_id')
        question_id = data.get('question_id')
        user_answer = data.get('answer')
        
        if not session_id or question_id is None or user_answer is None:
            return jsonify({'error': 'Missing required fields'}), 400
        
        # Get session
        session = user_sessions.get(session_id)
        if not session:
            return jsonify({'error': 'Invalid session'}), 404
        
        # Check answer
        result = simulator.check_answer(question_id, user_answer)
        
        # Store answer
        session['answers'].append({
            'question_id': question_id,
            'user_answer': user_answer,
            'correct': result['correct']
        })
        
        session['current_index'] += 1
        
        # Check if quiz is complete
        if session['current_index'] >= len(session['questions']):
            stats = simulator.get_statistics(session['answers'])
            return jsonify({
                'success': True,
                'completed': True,
                'result': result,
                'statistics': stats
            })
        
        # Get next question
        next_question = session['questions'][session['current_index']].copy()
        next_question.pop('is_phishing', None)
        next_question.pop('explanation', None)
        
        return jsonify({
            'success': True,
            'completed': False,
            'result': result,
            'current_question': session['current_index'] + 1,
            'total_questions': len(session['questions']),
            'next_question': next_question
        })
        
    except Exception as e:
        return jsonify({
            'success': False,
            'error': str(e)
        }), 500


@app.route('/api/quiz/questions', methods=['GET'])
def get_all_questions():
    """Get all available quiz questions (for preview)"""
    try:
        count = request.args.get('count', 10, type=int)
        difficulty = request.args.get('difficulty', None)
        
        questions = simulator.get_random_quiz(count=count, difficulty=difficulty)
        
        return jsonify({
            'success': True,
            'questions': questions
        })
        
    except Exception as e:
        return jsonify({
            'success': False,
            'error': str(e)
        }), 500


@app.route('/api/guide', methods=['GET'])
def get_guide():
    """Get phishing indicators guide"""
    try:
        guide = simulator.get_phishing_indicators_guide()
        
        return jsonify({
            'success': True,
            'guide': guide
        })
        
    except Exception as e:
        return jsonify({
            'success': False,
            'error': str(e)
        }), 500


@app.route('/api/analyze-batch', methods=['POST'])
def analyze_batch():
    """
    Analyze multiple URLs at once
    
    Request body:
    {
        "urls": ["url1", "url2", "url3"]
    }
    """
    try:
        data = request.get_json()
        
        if not data or 'urls' not in data:
            return jsonify({'error': 'URLs array is required'}), 400
        
        urls = data['urls']
        
        if not isinstance(urls, list):
            return jsonify({'error': 'URLs must be an array'}), 400
        
        results = []
        for url in urls[:10]:  # Limit to 10 URLs
            analysis = detector.analyze_url(url)
            results.append(analysis)
        
        return jsonify({
            'success': True,
            'results': results
        })
        
    except Exception as e:
        return jsonify({
            'success': False,
            'error': str(e)
        }), 500


if __name__ == '__main__':
    print("=" * 60)
    print("[START] Starting Phishing Detection API Server")
    print("=" * 60)
    print("\n[API] Available Endpoints:")
    print("  * GET  /api/health          - Health check")
    print("  * POST /api/analyze-email   - Analyze email content")
    print("  * POST /api/analyze-url     - Analyze URL")
    print("  * POST /api/analyze-batch   - Analyze multiple URLs")
    print("  * POST /api/quiz/start      - Start awareness quiz")
    print("  * POST /api/quiz/answer     - Submit quiz answer")
    print("  * GET  /api/quiz/questions  - Get quiz questions")
    print("  * GET  /api/guide           - Get phishing indicators guide")
    print("\n[SERVER] Server running on: http://localhost:5000")
    print("=" * 60 + "\n")
    
    app.run(debug=True, host='0.0.0.0', port=5000)
