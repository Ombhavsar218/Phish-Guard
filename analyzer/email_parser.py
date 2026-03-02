"""
Email Parsing Engine - Phase 1
Converts raw .eml files into structured investigation data
"""

import email
import re
from email import policy
from email.parser import BytesParser
from email.utils import parseaddr


class EmailParser:
    """
    Comprehensive email parser for phishing analysis
    """
    
    def __init__(self, email_file=None, email_content=None):
        self.email_file = email_file
        self.email_content = email_content
        self.parsed_email = None
        self.headers = {}
        self.body_text = ""
        self.body_html = ""
        self.attachments = []
        
    def parse(self):
        """Main parsing method"""
        if self.email_file:
            self._parse_from_file()
        elif self.email_content:
            self._parse_from_string()
        else:
            raise ValueError("No email source provided")
        
        self._extract_headers()
        self._extract_body()
        self._extract_attachments()
        
        return self._build_result()
    
    def _parse_from_file(self):
        """Parse from uploaded .eml file"""
        try:
            with open(self.email_file.path, 'rb') as f:
                self.parsed_email = BytesParser(policy=policy.default).parse(f)
        except Exception:
            # Fallback to simple parser
            self.email_file.seek(0)
            content = self.email_file.read()
            if isinstance(content, bytes):
                content = content.decode('utf-8', errors='ignore')
            self.parsed_email = email.message_from_string(content)
    
    def _parse_from_string(self):
        """Parse from email content string"""
        if isinstance(self.email_content, bytes):
            self.email_content = self.email_content.decode('utf-8', errors='ignore')
        self.parsed_email = email.message_from_string(self.email_content)
    
    def _extract_headers(self):
        """Extract all important headers"""
        if not self.parsed_email:
            return
        
        # Basic headers
        self.headers['subject'] = self._decode_header(self.parsed_email.get('Subject', ''))
        self.headers['from'] = self._decode_header(self.parsed_email.get('From', ''))
        self.headers['to'] = self._decode_header(self.parsed_email.get('To', ''))
        self.headers['date'] = self.parsed_email.get('Date', '')
        self.headers['message_id'] = self.parsed_email.get('Message-ID', '')
        
        # Authentication headers
        self.headers['spf'] = self._extract_spf()
        self.headers['dkim'] = self._extract_dkim()
        self.headers['dmarc'] = self._extract_dmarc()
        
        # Routing headers
        self.headers['reply_to'] = self._decode_header(self.parsed_email.get('Reply-To', ''))
        self.headers['x_originating_ip'] = self._extract_originating_ip()
        
        # Parse sender details
        self.headers['sender_name'], self.headers['sender_email'] = parseaddr(self.headers['from'])
    
    def _extract_spf(self):
        """Extract SPF authentication result"""
        auth_results = self.parsed_email.get('Authentication-Results', '')
        received_spf = self.parsed_email.get('Received-SPF', '')
        
        if 'spf=pass' in auth_results.lower():
            return 'pass'
        elif 'spf=fail' in auth_results.lower():
            return 'fail'
        elif 'pass' in received_spf.lower():
            return 'pass'
        elif 'fail' in received_spf.lower():
            return 'fail'
        
        return 'none'
    
    def _extract_dkim(self):
        """Extract DKIM authentication result"""
        auth_results = self.parsed_email.get('Authentication-Results', '')
        
        if 'dkim=pass' in auth_results.lower():
            return 'pass'
        elif 'dkim=fail' in auth_results.lower():
            return 'fail'
        
        return 'none'
    
    def _extract_dmarc(self):
        """Extract DMARC authentication result"""
        auth_results = self.parsed_email.get('Authentication-Results', '')
        
        if 'dmarc=pass' in auth_results.lower():
            return 'pass'
        elif 'dmarc=fail' in auth_results.lower():
            return 'fail'
        
        return 'none'
    
    def _extract_originating_ip(self):
        """Extract originating IP address"""
        x_orig_ip = self.parsed_email.get('X-Originating-IP', '')
        if x_orig_ip:
            match = re.search(r'\[?(\d{1,3}\.\d{1,3}\.\d{1,3}\.\d{1,3})\]?', x_orig_ip)
            if match:
                return match.group(1)
        
        received = self.parsed_email.get('Received', '')
        if received:
            match = re.search(r'\[?(\d{1,3}\.\d{1,3}\.\d{1,3}\.\d{1,3})\]?', received)
            if match:
                return match.group(1)
        
        return ''
    
    def _decode_header(self, header_value):
        """Decode email header that might be encoded"""
        if not header_value:
            return ''
        
        try:
            decoded_parts = email.header.decode_header(header_value)
            decoded_string = ''
            for part, encoding in decoded_parts:
                if isinstance(part, bytes):
                    decoded_string += part.decode(encoding or 'utf-8', errors='ignore')
                else:
                    decoded_string += part
            return decoded_string
        except:
            return str(header_value)
    
    def _extract_body(self):
        """Extract email body (text and HTML)"""
        if not self.parsed_email:
            return
        
        if self.parsed_email.is_multipart():
            for part in self.parsed_email.walk():
                content_type = part.get_content_type()
                content_disposition = str(part.get('Content-Disposition', ''))
                
                if 'attachment' in content_disposition:
                    continue
                
                try:
                    payload = part.get_payload(decode=True)
                    if payload:
                        charset = part.get_content_charset() or 'utf-8'
                        decoded_payload = payload.decode(charset, errors='ignore')
                        
                        if content_type == 'text/plain':
                            self.body_text += decoded_payload
                        elif content_type == 'text/html':
                            self.body_html += decoded_payload
                except:
                    pass
        else:
            try:
                payload = self.parsed_email.get_payload(decode=True)
                if payload:
                    charset = self.parsed_email.get_content_charset() or 'utf-8'
                    decoded_payload = payload.decode(charset, errors='ignore')
                    
                    content_type = self.parsed_email.get_content_type()
                    if content_type == 'text/plain':
                        self.body_text = decoded_payload
                    elif content_type == 'text/html':
                        self.body_html = decoded_payload
            except:
                pass
    
    def _extract_attachments(self):
        """Extract attachment information"""
        if not self.parsed_email or not self.parsed_email.is_multipart():
            return
        
        for part in self.parsed_email.walk():
            content_disposition = str(part.get('Content-Disposition', ''))
            
            if 'attachment' in content_disposition:
                filename = part.get_filename()
                if filename:
                    filename = self._decode_header(filename)
                    
                    attachment_info = {
                        'filename': filename,
                        'content_type': part.get_content_type(),
                        'size': len(part.get_payload(decode=True) or b''),
                    }
                    self.attachments.append(attachment_info)
    
    def _extract_urls(self, text):
        """Extract all URLs from text"""
        url_pattern = r'https?://[^\s<>"{}|\\^`\[\]]+'
        return list(set(re.findall(url_pattern, text)))
    
    def _build_result(self):
        """Build structured result dictionary"""
        full_content = self.body_text + '\n' + self.body_html
        urls = self._extract_urls(full_content)
        
        result = {
            'headers': self.headers,
            'body_text': self.body_text,
            'body_html': self.body_html,
            'full_content': full_content,
            'attachments': self.attachments,
            'urls': urls,
            'metadata': {
                'has_attachments': len(self.attachments) > 0,
                'attachment_count': len(self.attachments),
                'url_count': len(urls),
                'body_length': len(full_content),
            }
        }
        
        return result


def parse_email_file(email_file):
    """Convenience function to parse an email file"""
    parser = EmailParser(email_file=email_file)
    return parser.parse()
