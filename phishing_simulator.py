"""
Phishing Simulation and Awareness Testing Engine
Provides phishing templates and quiz functionality
"""

import json
import random
from typing import Dict, List

class PhishingSimulator:
    """Manages phishing awareness quizzes and training simulations"""
    
    def __init__(self):
        self.quiz_questions = self._load_quiz_questions()
        self.phishing_templates = self._load_templates()
    
    def _load_quiz_questions(self) -> List[Dict]:
        """Load phishing awareness quiz questions"""
        return [
            {
                'id': 1,
                'type': 'email',
                'difficulty': 'easy',
                'is_phishing': True,
                'email': {
                    'from': 'security@paypa1-verify.tk',
                    'subject': 'URGENT: Verify your account NOW!',
                    'body': '''Dear Customer,
                    
Your PayPal account has been limited due to unusual activity. You must verify your identity within 24 hours or your account will be permanently suspended.

Click here to verify now: http://paypal-secure-login.tk/verify

This is an automated message. Do not reply.

PayPal Security Team''',
                    'red_flags': [
                        'Misspelled domain (paypa1 instead of paypal)',
                        'Suspicious TLD (.tk)',
                        'Creates urgency and fear',
                        'Threatens account suspension',
                        'Suspicious URL'
                    ]
                },
                'explanation': 'This is a classic phishing email. PayPal would never use a .tk domain or threaten immediate suspension. The sender domain is misspelled to look like PayPal.'
            },
            {
                'id': 2,
                'type': 'email',
                'difficulty': 'medium',
                'is_phishing': True,
                'email': {
                    'from': 'Microsoft Security <noreply@microsoft-security-team.com>',
                    'subject': 'Security Alert: New Sign-in from Unknown Device',
                    'body': '''Hello,

We detected a new sign-in to your Microsoft account from an unrecognized device in Russia.

Device: Windows PC
Location: Moscow, Russia
Time: January 19, 2026 2:30 PM

If this was you, you can safely ignore this email. If not, please secure your account immediately:

Review Activity: https://account-microsoft.com.verify-security.net/review

Thank you,
Microsoft Account Team''',
                    'red_flags': [
                        'Suspicious subdomain structure',
                        'Domain is not microsoft.com',
                        'URL uses microsoft.com as subdomain to trick users',
                        'Creates panic with foreign location'
                    ]
                },
                'explanation': 'The URL is deceptive - "account-microsoft.com.verify-security.net" is actually owned by verify-security.net, not Microsoft. This is a common tactic to make URLs look legitimate.'
            },
            {
                'id': 3,
                'type': 'email',
                'difficulty': 'easy',
                'is_phishing': True,
                'email': {
                    'from': 'Amazon <deals@amazon-prime-offers.xyz>',
                    'subject': 'Congratulations! You\'ve Won a $500 Amazon Gift Card!',
                    'body': '''Dear Lucky Winner,

You have been randomly selected to receive a $500 Amazon Gift Card!

To claim your prize, click the link below and enter your account details:

CLAIM YOUR PRIZE NOW: http://amazon-gift-claim.xyz/winner

This offer expires in 2 hours!

Amazon Rewards Team''',
                    'red_flags': [
                        'Too good to be true offer',
                        'Suspicious .xyz domain',
                        'Amazon doesn\'t randomly give away gift cards',
                        'Creates false urgency',
                        'Asks for account details'
                    ]
                },
                'explanation': 'Amazon does not randomly select winners for gift cards via email. The .xyz domain and urgency tactics are clear phishing indicators.'
            },
            {
                'id': 4,
                'type': 'email',
                'difficulty': 'hard',
                'is_phishing': True,
                'email': {
                    'from': 'IT Department <it-support@yourcompany.com>',
                    'subject': 'Required: Update Your Email Password',
                    'body': '''Hello Team,

As part of our quarterly security update, all employees must update their email passwords by end of day.

Please use the secure portal to update your credentials:

Employee Portal: https://portal.yourcompany.com.securelogin.net/update

Failure to update will result in account deactivation tomorrow morning.

Thank you for your cooperation.

IT Support Team
Extension: 5555''',
                    'red_flags': [
                        'Domain spoofing (yourcompany.com.securelogin.net)',
                        'Threatens account deactivation',
                        'Legitimate IT would not force password changes via email link',
                        'Creates urgency with deadline'
                    ]
                },
                'explanation': 'Even though it appears to come from your company, the URL reveals it\'s fake. Real IT departments use official portals and don\'t threaten immediate deactivation.'
            },
            {
                'id': 5,
                'type': 'email',
                'difficulty': 'medium',
                'is_phishing': False,
                'email': {
                    'from': 'GitHub <noreply@github.com>',
                    'subject': '[GitHub] Your password has been changed',
                    'body': '''Hi there,

This is a confirmation that the password for your account was recently changed.

If you did not make this change, please reset your password immediately:

https://github.com/password_reset

You can also contact support at support@github.com

Thanks,
The GitHub Team''',
                    'red_flags': []
                },
                'explanation': 'This is a legitimate email. The domain is correct (github.com), the URL goes to the official site, and it provides alternative contact methods. Password change notifications are standard security practice.'
            },
            {
                'id': 6,
                'type': 'email',
                'difficulty': 'hard',
                'is_phishing': False,
                'email': {
                    'from': 'Apple <no_reply@email.apple.com>',
                    'subject': 'Your receipt from Apple',
                    'body': '''Dear Customer,

Thank you for your purchase.

Order Details:
- 1Password (1 year subscription) - $35.99
- Order Date: January 19, 2026

You can view your receipt and manage subscriptions in your Apple ID account settings.

If you have questions, visit Apple Support.

Apple Inc.''',
                    'red_flags': []
                },
                'explanation': 'This is legitimate. Apple uses email.apple.com for receipts. The email doesn\'t ask for any information or contain suspicious links. It simply confirms a purchase.'
            },
            {
                'id': 7,
                'type': 'url',
                'difficulty': 'easy',
                'is_phishing': True,
                'url': 'http://192.168.1.100/banking/login.php',
                'red_flags': [
                    'Uses IP address instead of domain',
                    'No HTTPS encryption',
                    'Banks never use IP addresses'
                ],
                'explanation': 'Legitimate banking sites always use proper domain names and HTTPS. An IP address is a major red flag.'
            },
            {
                'id': 8,
                'type': 'url',
                'difficulty': 'medium',
                'is_phishing': True,
                'url': 'https://www.аpple.com/login',
                'red_flags': [
                    'Homograph attack using Cyrillic "а" instead of Latin "a"',
                    'Looks identical but different character encoding',
                    'Domain is not actually apple.com'
                ],
                'explanation': 'This URL uses a Cyrillic "а" that looks identical to the Latin "a". This is called a homograph attack and can fool even careful users.'
            },
            {
                'id': 9,
                'type': 'url',
                'difficulty': 'easy',
                'is_phishing': True,
                'url': 'https://secure-netflix-billing-update.com/payment',
                'red_flags': [
                    'Not netflix.com domain',
                    'Uses "netflix" in subdomain to appear legitimate',
                    'Asks for payment information'
                ],
                'explanation': 'Netflix\'s real domain is netflix.com. This site just includes "netflix" in its domain name to trick users.'
            },
            {
                'id': 10,
                'type': 'url',
                'difficulty': 'hard',
                'is_phishing': False,
                'url': 'https://www.paypal.com/signin',
                'red_flags': [],
                'explanation': 'This is the legitimate PayPal login page. The domain is exactly paypal.com with HTTPS encryption.'
            }
        ]
    
    def _load_templates(self) -> List[Dict]:
        """Load phishing email templates for simulation"""
        return [
            {
                'name': 'Account Verification',
                'category': 'credential_harvesting',
                'difficulty': 'medium',
                'template': {
                    'subject': 'Action Required: Verify Your {COMPANY} Account',
                    'body': '''Dear {NAME},

We have detected unusual activity on your {COMPANY} account. For your security, we need you to verify your identity.

Please click the link below to confirm your account details:

{PHISHING_LINK}

If you do not verify within 24 hours, your account may be temporarily suspended.

Thank you,
{COMPANY} Security Team'''
                }
            },
            {
                'name': 'Prize Winner',
                'category': 'social_engineering',
                'difficulty': 'easy',
                'template': {
                    'subject': 'Congratulations! You\'ve Won!',
                    'body': '''Dear Lucky Winner,

You have been selected as the winner of our {PRIZE} giveaway!

To claim your prize, please visit:

{PHISHING_LINK}

This offer expires soon, so act fast!

Congratulations,
{COMPANY} Rewards Team'''
                }
            },
            {
                'name': 'IT Security Update',
                'category': 'internal_phishing',
                'difficulty': 'hard',
                'template': {
                    'subject': 'Mandatory: Security Policy Update',
                    'body': '''Hello {NAME},

Our IT department is implementing new security measures. All employees must update their credentials through our secure portal:

{PHISHING_LINK}

This is mandatory and must be completed by end of business today.

IT Support Team
{COMPANY}'''
                }
            }
        ]
    
    def get_random_quiz(self, count: int = 5, difficulty: str = None) -> List[Dict]:
        """
        Get random quiz questions
        
        Args:
            count: Number of questions to return
            difficulty: Filter by difficulty (easy/medium/hard) or None for all
            
        Returns:
            List of quiz questions
        """
        questions = self.quiz_questions
        
        if difficulty:
            questions = [q for q in questions if q.get('difficulty') == difficulty]
        
        # Shuffle and return requested count
        random.shuffle(questions)
        return questions[:count]
    
    def check_answer(self, question_id: int, user_answer: bool) -> Dict:
        """
        Check if user's answer is correct
        
        Args:
            question_id: ID of the question
            user_answer: User's answer (True for phishing, False for legitimate)
            
        Returns:
            Result with correctness and explanation
        """
        question = next((q for q in self.quiz_questions if q['id'] == question_id), None)
        
        if not question:
            return {'error': 'Question not found'}
        
        is_correct = question['is_phishing'] == user_answer
        
        return {
            'correct': is_correct,
            'explanation': question['explanation'],
            'red_flags': question.get('email', {}).get('red_flags', question.get('red_flags', [])),
            'actual_answer': 'Phishing' if question['is_phishing'] else 'Legitimate'
        }
    
    def get_phishing_indicators_guide(self) -> Dict:
        """Get comprehensive guide on phishing indicators"""
        return {
            'email_indicators': [
                {
                    'category': 'Sender Address',
                    'red_flags': [
                        'Misspelled domain names (paypa1.com instead of paypal.com)',
                        'Suspicious TLDs (.tk, .ml, .xyz)',
                        'Free email services for business communications',
                        'Display name doesn\'t match email address'
                    ]
                },
                {
                    'category': 'Message Content',
                    'red_flags': [
                        'Urgent or threatening language',
                        'Requests for personal information',
                        'Poor grammar and spelling',
                        'Generic greetings ("Dear Customer")',
                        'Too good to be true offers'
                    ]
                },
                {
                    'category': 'Links and Attachments',
                    'red_flags': [
                        'Mismatched URLs (display text vs actual link)',
                        'Shortened URLs hiding destination',
                        'Unexpected attachments',
                        'Links to IP addresses',
                        'Suspicious file extensions (.exe, .zip)'
                    ]
                }
            ],
            'url_indicators': [
                {
                    'category': 'Domain Issues',
                    'red_flags': [
                        'Misspelled legitimate domains',
                        'Extra words or characters',
                        'Suspicious subdomains',
                        'IP addresses instead of domains',
                        'Homograph attacks (lookalike characters)'
                    ]
                },
                {
                    'category': 'Security',
                    'red_flags': [
                        'No HTTPS/SSL encryption',
                        'Invalid or expired SSL certificates',
                        'Mixed content warnings'
                    ]
                }
            ],
            'best_practices': [
                'Verify sender through official channels',
                'Hover over links before clicking',
                'Check URL carefully in address bar',
                'Never provide credentials via email link',
                'Enable two-factor authentication',
                'Keep software updated',
                'Report suspicious emails to IT',
                'When in doubt, contact the company directly'
            ]
        }
    
    def get_statistics(self, user_answers: List[Dict]) -> Dict:
        """
        Calculate user performance statistics
        
        Args:
            user_answers: List of {question_id, user_answer, correct}
            
        Returns:
            Statistics dictionary
        """
        if not user_answers:
            return {
                'total': 0,
                'correct': 0,
                'accuracy': 0,
                'grade': 'N/A'
            }
        
        total = len(user_answers)
        correct = sum(1 for a in user_answers if a.get('correct', False))
        accuracy = (correct / total) * 100
        
        # Determine grade
        if accuracy >= 90:
            grade = 'Excellent'
            message = 'You have excellent phishing detection skills!'
        elif accuracy >= 75:
            grade = 'Good'
            message = 'Good job! Keep practicing to improve.'
        elif accuracy >= 60:
            grade = 'Fair'
            message = 'You\'re getting there. Review the red flags and try again.'
        else:
            grade = 'Needs Improvement'
            message = 'Consider additional security awareness training.'
        
        return {
            'total': total,
            'correct': correct,
            'incorrect': total - correct,
            'accuracy': round(accuracy, 1),
            'grade': grade,
            'message': message
        }


def main():
    """Test the phishing simulator"""
    simulator = PhishingSimulator()
    
    print("=" * 60)
    print("PHISHING AWARENESS QUIZ SIMULATOR")
    print("=" * 60)
    
    # Get random quiz
    quiz = simulator.get_random_quiz(count=3)
    
    print(f"\n[QUIZ] Sample Quiz Questions ({len(quiz)} questions):\n")
    
    for i, question in enumerate(quiz, 1):
        print(f"\n{'='*60}")
        print(f"Question {i} (Difficulty: {question['difficulty'].upper()})")
        print(f"{'='*60}")
        
        if question['type'] == 'email':
            email = question['email']
            print(f"\nFrom: {email['from']}")
            print(f"Subject: {email['subject']}")
            print(f"\n{email['body']}")
        else:
            print(f"\nURL: {question['url']}")
        
        print(f"\n[?] Is this phishing? (Answer: {'YES' if question['is_phishing'] else 'NO'})")
        print(f"\n[INFO] Explanation: {question['explanation']}")
        
        if question.get('email', {}).get('red_flags') or question.get('red_flags'):
            red_flags = question.get('email', {}).get('red_flags', question.get('red_flags', []))
            print(f"\n[FLAGS] Red Flags:")
            for flag in red_flags:
                print(f"  * {flag}")
    
    # Show indicators guide
    print(f"\n\n{'='*60}")
    print("PHISHING INDICATORS GUIDE")
    print(f"{'='*60}")
    
    guide = simulator.get_phishing_indicators_guide()
    
    print("\n[EMAIL] EMAIL INDICATORS:")
    for category in guide['email_indicators']:
        print(f"\n  {category['category']}:")
        for flag in category['red_flags']:
            print(f"    * {flag}")
    
    print("\n\n[URL] URL INDICATORS:")
    for category in guide['url_indicators']:
        print(f"\n  {category['category']}:")
        for flag in category['red_flags']:
            print(f"    * {flag}")
    
    print("\n\n[CHECK] BEST PRACTICES:")
    for practice in guide['best_practices']:
        print(f"  * {practice}")
    
    print("\n" + "=" * 60)


if __name__ == '__main__':
    main()
