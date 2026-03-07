"""
PFSense API Client for DCM Pfsense APT Manager.

This module provides the PFSenseClient class for communicating with PFSense firewalls.
"""

import requests
import urllib3
from typing import Dict, Any, Optional
import logging
import xml.etree.ElementTree as ET
from io import BytesIO

# Disable SSL warnings since we're ignoring certificate validation
urllib3.disable_warnings(urllib3.exceptions.InsecureRequestWarning)

logger = logging.getLogger(__name__)


class PFSenseConnectionError(Exception):
    """Raised when connection to PFSense firewall fails."""
    pass


class PFSenseAuthenticationError(Exception):
    """Raised when authentication to PFSense firewall fails."""
    pass


class PFSenseClient:
    """
    Client for interacting with PFSense firewall API.
    
    This client handles all communication with the PFSense firewall including
    configuration retrieval, restoration, and hardening operations.
    """
    
    def __init__(
        self,
        host: str,
        username: str,
        password: str,
        verify_ssl: bool = False,
        timeout: int = 10
    ):
        """
        Initialize PFSense client.
        
        Args:
            host: PFSense firewall IP address or hostname
            username: Username for authentication
            password: Password for authentication
            verify_ssl: Whether to verify SSL certificates (default: False)
            timeout: Request timeout in seconds (default: 30)
        """
        self.host = host.rstrip('/')
        self.username = username
        self.password = password
        self.verify_ssl = verify_ssl
        self.timeout = timeout
        self.session = requests.Session()
        self.session.verify = verify_ssl
        
        # Ensure host has protocol
        if not self.host.startswith(('http://', 'https://')):
            self.host = f'https://{self.host}'
        
        logger.info(f"Initialized PFSense client for {self.host}")
        
        # Login to establish session
        self._login()
    
    def _login(self):
        """
        Login to PFSense to establish authenticated session.
        
        Raises:
            PFSenseAuthenticationError: If login fails
        """
        try:
            # Step 1: Get login page to extract CSRF token
            response = self.session.get(f'{self.host}/', timeout=self.timeout)
            
            if response.status_code != 200:
                raise PFSenseConnectionError(
                    f"Failed to access PFSense login page: HTTP {response.status_code}"
                )
            
            # Extract CSRF token
            import re
            csrf_match = re.search(r'name=["\']__csrf_magic["\'] value=["\'](.*?)["\']', response.text)
            csrf_token = csrf_match.group(1) if csrf_match else None
            
            if not csrf_token:
                logger.warning("Could not find CSRF token, attempting login without it")
            
            # Step 2: Submit login form
            login_data = {
                '__csrf_magic': csrf_token,
                'usernamefld': self.username,
                'passwordfld': self.password,
                'login': 'Sign In'
            }
            
            response = self.session.post(
                f'{self.host}/index.php',
                data=login_data,
                timeout=self.timeout,
                allow_redirects=True
            )
            
            # Check if login was successful
            if response.status_code == 200:
                # Check if we're still on login page (login failed)
                if 'usernamefld' in response.text or 'passwordfld' in response.text:
                    raise PFSenseAuthenticationError(
                        f"Login failed for user '{self.username}'. Please check your credentials."
                    )
                logger.info(f"Successfully logged in to PFSense as {self.username}")
            else:
                raise PFSenseAuthenticationError(
                    f"Login failed: HTTP {response.status_code}"
                )
                
        except (PFSenseConnectionError, PFSenseAuthenticationError):
            raise
        except Exception as e:
            raise PFSenseConnectionError(
                f"Error during login: {str(e)}"
            )
    
    def test_connection(self) -> bool:
        """
        Test connection to PFSense firewall.
        
        Returns:
            True if connection successful, False otherwise
            
        Raises:
            PFSenseConnectionError: If connection fails with details
            PFSenseAuthenticationError: If authentication fails
        """
        try:
            # Try to access the PFSense main page (more reliable than API)
            response = self.session.get(
                f'{self.host}/',
                timeout=self.timeout
            )
            
            # Check for authentication failure
            if response.status_code == 401:
                raise PFSenseAuthenticationError(
                    f"Authentication failed for user '{self.username}'. "
                    "Please check your credentials."
                )
            
            # Check for other HTTP errors
            if response.status_code >= 400:
                raise PFSenseConnectionError(
                    f"HTTP {response.status_code}: Failed to connect to PFSense at {self.host}. "
                    f"Server returned: {response.reason}"
                )
            
            # Verify this is actually a PFSense firewall
            if not self._is_pfsense_firewall(response):
                raise PFSenseConnectionError(
                    f"Target host {self.host} does not appear to be a PFSense firewall. "
                    "Please verify the IP address and ensure PFSense is running."
                )
            
            logger.info(f"Successfully connected to PFSense at {self.host}")
            return True
            
        except requests.exceptions.Timeout:
            raise PFSenseConnectionError(
                f"Connection timeout: PFSense firewall at {self.host} did not respond within {self.timeout} seconds. "
                "Please check the IP address and network connectivity."
            )
        except requests.exceptions.ConnectionError as e:
            raise PFSenseConnectionError(
                f"Network error: Unable to reach PFSense firewall at {self.host}. "
                f"Please verify the IP address and ensure the firewall is accessible. Details: {str(e)}"
            )
        except requests.exceptions.RequestException as e:
            raise PFSenseConnectionError(
                f"Request failed: Error connecting to PFSense at {self.host}. Details: {str(e)}"
            )
    
    def _is_pfsense_firewall(self, response: requests.Response) -> bool:
        """
        Check if the response indicates this is a PFSense firewall.
        
        Args:
            response: HTTP response from the target
            
        Returns:
            True if target appears to be PFSense, False otherwise
        """
        # Check for PFSense-specific headers or content
        headers = response.headers
        content = response.text.lower()
        
        # Look for PFSense indicators
        pfsense_indicators = [
            'pfsense' in content,
            'x-frame-options' in headers and 'sameorigin' in headers.get('x-frame-options', '').lower(),
            'server' in headers and 'nginx' in headers.get('server', '').lower(),
            '/csrf/csrf-magic.js' in content,
            'pf-logo' in content,
        ]
        
        # If we find any PFSense indicators, consider it valid
        return any(pfsense_indicators)
    
    def get_config(self) -> Dict[str, Any]:
        """
        Retrieve the complete firewall configuration.
        
        Returns:
            Dictionary containing the full PFSense configuration
            
        Raises:
            PFSenseConnectionError: If retrieval fails
        """
        try:
            return self._get_config_internal()
        except PFSenseConnectionError as e:
            # Check if it's a session expiry issue
            if "HTML instead of XML" in str(e) or "Authentication" in str(e):
                logger.warning("Session may have expired, attempting re-login...")
                try:
                    self._login()
                    logger.info("Re-login successful, retrying config retrieval")
                    return self._get_config_internal()
                except Exception as login_error:
                    logger.error(f"Re-login failed: {login_error}")
                    raise PFSenseConnectionError(
                        f"Session expired and re-login failed: {login_error}"
                    )
            raise
    
    def _get_config_internal(self) -> Dict[str, Any]:
        """
        Internal method to retrieve configuration (without auto re-login).
        """
        try:
            # Step 1: Get backup page to extract fresh CSRF token
            response = self.session.get(
                f'{self.host}/diag_backup.php',
                timeout=self.timeout
            )
            
            if response.status_code == 401:
                raise PFSenseAuthenticationError(
                    "Authentication failed while accessing backup page"
                )
            
            if response.status_code != 200:
                raise PFSenseConnectionError(
                    f"Failed to access backup page: HTTP {response.status_code}"
                )
            
            # Check if we got redirected to login page (session expired)
            if 'usernamefld' in response.text or 'passwordfld' in response.text:
                raise PFSenseConnectionError(
                    "Received HTML instead of XML configuration. Authentication may have failed."
                )
            
            # Extract CSRF token from backup page
            import re
            csrf_match = re.search(r'name=["\']__csrf_magic["\'] value=["\'](.*?)["\']', response.text)
            csrf_token = csrf_match.group(1) if csrf_match else None
            
            if not csrf_token:
                logger.warning("Could not find CSRF token on backup page")
            
            # Step 2: Submit backup download form with proper parameters
            form_data = {
                '__csrf_magic': csrf_token,
                'download': 'download',
                'backuparea': '',  # Empty means "All"
                'donotbackuprrd': 'yes',  # Don't backup RRD data
            }
            
            response = self.session.post(
                f'{self.host}/diag_backup.php',
                data=form_data,
                timeout=self.timeout
            )
            
            if response.status_code == 401:
                raise PFSenseAuthenticationError(
                    "Authentication failed while retrieving configuration"
                )
            
            if response.status_code != 200:
                raise PFSenseConnectionError(
                    f"Failed to retrieve configuration: HTTP {response.status_code}"
                )
            
            # Verify we got XML, not HTML
            if not response.text.strip().startswith('<?xml'):
                raise PFSenseConnectionError(
                    "Received HTML instead of XML configuration. Authentication may have failed."
                )
            
            # Parse XML configuration
            config_dict = self._parse_pfsense_xml(response.content)
            
            logger.info("Successfully retrieved PFSense configuration")
            return config_dict
            
        except (PFSenseConnectionError, PFSenseAuthenticationError):
            raise
        except Exception as e:
            raise PFSenseConnectionError(
                f"Error retrieving configuration: {str(e)}"
            )
    
    def backup_config(self) -> bytes:
        """
        Get configuration backup as bytes.
        
        Returns:
            Configuration backup as bytes (XML format)
            
        Raises:
            PFSenseConnectionError: If backup fails
        """
        try:
            # Step 1: Get backup page to extract fresh CSRF token
            response = self.session.get(
                f'{self.host}/diag_backup.php',
                timeout=self.timeout
            )
            
            if response.status_code == 401:
                raise PFSenseAuthenticationError(
                    "Authentication failed while accessing backup page"
                )
            
            if response.status_code != 200:
                raise PFSenseConnectionError(
                    f"Failed to access backup page: HTTP {response.status_code}"
                )
            
            # Extract CSRF token from backup page
            import re
            csrf_match = re.search(r'name=["\']__csrf_magic["\'] value=["\'](.*?)["\']', response.text)
            csrf_token = csrf_match.group(1) if csrf_match else None
            
            if not csrf_token:
                logger.warning("Could not find CSRF token on backup page")
            
            # Step 2: Submit backup download form with proper parameters
            form_data = {
                '__csrf_magic': csrf_token,
                'download': 'download',
                'backuparea': '',  # Empty means "All"
                'donotbackuprrd': 'yes',  # Don't backup RRD data
            }
            
            response = self.session.post(
                f'{self.host}/diag_backup.php',
                data=form_data,
                timeout=self.timeout
            )
            
            if response.status_code == 401:
                raise PFSenseAuthenticationError(
                    "Authentication failed while backing up configuration"
                )
            
            if response.status_code != 200:
                raise PFSenseConnectionError(
                    f"Failed to backup configuration: HTTP {response.status_code}"
                )
            
            # Verify we got XML, not HTML
            if not response.content.strip().startswith(b'<?xml'):
                raise PFSenseConnectionError(
                    "Received HTML instead of XML configuration. Authentication may have failed."
                )
            
            logger.info("Successfully backed up PFSense configuration")
            return response.content
            
        except (PFSenseConnectionError, PFSenseAuthenticationError):
            raise
        except Exception as e:
            raise PFSenseConnectionError(
                f"Error backing up configuration: {str(e)}"
            )
    
    def get_config_raw(self) -> bytes:
        """
        Get raw configuration XML without parsing.
        
        Returns:
            Raw XML configuration as bytes
            
        Raises:
            PFSenseConnectionError: If retrieval fails
        """
        return self.backup_config()
    
    def get_system_info(self) -> Dict[str, Any]:
        """
        Get PFSense system information.
        
        Returns:
            Dictionary containing system information (version, hostname, etc.)
            
        Raises:
            PFSenseConnectionError: If retrieval fails
        """
        try:
            # Try API endpoint first
            response = self.session.get(
                f'{self.host}/api/v1/system/status',
                timeout=self.timeout
            )
            
            if response.status_code == 200:
                return response.json()
            
            # Fallback: parse from dashboard or status page
            response = self.session.get(
                f'{self.host}/index.php',
                timeout=self.timeout
            )
            
            if response.status_code != 200:
                raise PFSenseConnectionError(
                    f"Failed to retrieve system info: HTTP {response.status_code}"
                )
            
            # Extract basic info from HTML (simplified)
            system_info = {
                'hostname': self._extract_hostname(response.text),
                'version': self._extract_version(response.text),
                'platform': 'PFSense'
            }
            
            logger.info("Successfully retrieved PFSense system information")
            return system_info
            
        except (PFSenseConnectionError, PFSenseAuthenticationError):
            raise
        except Exception as e:
            raise PFSenseConnectionError(
                f"Error retrieving system info: {str(e)}"
            )
    
    def _parse_pfsense_xml(self, xml_content: bytes) -> Dict[str, Any]:
        """
        Parse PFSense XML configuration into a dictionary.
        
        Args:
            xml_content: Raw XML configuration bytes
            
        Returns:
            Dictionary representation of the configuration
        """
        try:
            # Try to clean up common XML issues
            xml_str = xml_content.decode('utf-8', errors='ignore')
            
            # Remove invalid XML characters
            import re
            # Remove control characters except tab, newline, carriage return
            xml_str = re.sub(r'[\x00-\x08\x0B\x0C\x0E-\x1F\x7F]', '', xml_str)
            
            # Parse the cleaned XML
            root = ET.fromstring(xml_str.encode('utf-8'))
            config = self._xml_to_dict(root)
            
            # Ensure all required sections exist
            if 'pfsense' not in config:
                config = {'pfsense': config}
            
            pfsense_config = config.get('pfsense', {})
            
            # Normalize structure to ensure required components
            normalized = {
                'system': pfsense_config.get('system', {}),
                'interfaces': pfsense_config.get('interfaces', {}),
                'firewall': {
                    'rules': pfsense_config.get('filter', {}).get('rule', []),
                    'nat': pfsense_config.get('nat', {})
                },
                'users': pfsense_config.get('system', {}).get('user', []),
                'version': pfsense_config.get('version', 'unknown'),
                '_raw_xml': xml_str  # Store raw XML for restoration
            }
            
            return normalized
            
        except ET.ParseError as e:
            # If parsing still fails, store as raw and create minimal structure
            logger.warning(f"XML parsing failed: {str(e)}. Storing as raw configuration.")
            return {
                'system': {},
                'interfaces': {},
                'firewall': {'rules': [], 'nat': {}},
                'users': [],
                'version': 'unknown',
                '_raw_xml': xml_content.decode('utf-8', errors='ignore'),
                '_parse_error': str(e)
            }
    
    def _xml_to_dict(self, element: ET.Element) -> Dict[str, Any]:
        """
        Convert XML element to dictionary recursively.
        
        Args:
            element: XML element to convert
            
        Returns:
            Dictionary representation
        """
        result = {}
        
        # Handle element text
        if element.text and element.text.strip():
            return element.text.strip()
        
        # Handle child elements
        for child in element:
            child_data = self._xml_to_dict(child)
            
            if child.tag in result:
                # Handle multiple elements with same tag (convert to list)
                if not isinstance(result[child.tag], list):
                    result[child.tag] = [result[child.tag]]
                result[child.tag].append(child_data)
            else:
                result[child.tag] = child_data
        
        # Handle attributes
        if element.attrib:
            result['@attributes'] = element.attrib
        
        return result if result else None
    
    def _extract_hostname(self, html: str) -> str:
        """Extract hostname from HTML content."""
        # Simple extraction - in production, use proper HTML parsing
        import re
        match = re.search(r'<title>([^<]+)</title>', html, re.IGNORECASE)
        if match:
            title = match.group(1)
            # PFSense titles often include hostname
            if '.' in title or 'pfsense' in title.lower():
                return title.split('-')[0].strip() if '-' in title else 'pfsense'
        return 'unknown'
    
    def _extract_version(self, html: str) -> str:
        """Extract PFSense version from HTML content."""
        import re
        # Look for version patterns
        patterns = [
            r'Version\s+([0-9]+\.[0-9]+\.[0-9]+)',
            r'pfSense\s+([0-9]+\.[0-9]+)',
        ]
        for pattern in patterns:
            match = re.search(pattern, html, re.IGNORECASE)
            if match:
                return match.group(1)
        return 'unknown'
    
    def restore_config(self, config: Dict[str, Any]) -> bool:
        """
        Restore firewall configuration via web interface.
        
        Args:
            config: Configuration dictionary to restore
            
        Returns:
            True if restoration successful
            
        Raises:
            PFSenseConnectionError: If restoration fails
        """
        max_retries = 3
        retry_count = 0
        
        while retry_count < max_retries:
            try:
                # Get raw XML if available, otherwise convert dict to XML
                if '_raw_xml' in config:
                    xml_content = config['_raw_xml'].encode('utf-8')
                else:
                    xml_content = self._dict_to_pfsense_xml(config)
                
                # Step 1: Get restore page to extract fresh CSRF token
                response = self.session.get(
                    f'{self.host}/diag_backup.php',
                    timeout=self.timeout
                )
                
                if response.status_code == 401:
                    raise PFSenseAuthenticationError(
                        "Authentication failed while accessing restore page"
                    )
                
                if response.status_code != 200:
                    raise PFSenseConnectionError(
                        f"Failed to access restore page: HTTP {response.status_code}"
                    )
                
                # Extract CSRF token
                import re
                csrf_match = re.search(r'name=["\']__csrf_magic["\'] value=["\'](.*?)["\']', response.text)
                csrf_token = csrf_match.group(1) if csrf_match else None
                
                # Step 2: Upload configuration via form
                files = {
                    'conffile': ('config.xml', BytesIO(xml_content), 'text/xml')
                }
                
                # Include reboot=false to prevent automatic reboot
                data = {
                    '__csrf_magic': csrf_token,
                    'restorearea': '',  # Empty means "All"
                    'restore': 'Restore Configuration',
                    'reboot': 'false',  # Prevent automatic reboot
                    'donotreboot': 'yes'  # Alternative parameter for some versions
                }
                
                response = self.session.post(
                    f'{self.host}/diag_backup.php',
                    files=files,
                    data=data,
                    timeout=self.timeout * 2  # Restoration may take longer
                )
                
                if response.status_code == 401:
                    raise PFSenseAuthenticationError(
                        "Authentication failed while restoring configuration"
                    )
                
                if response.status_code == 403:
                    raise PFSenseConnectionError(
                        "HTTP 403 Forbidden - Web restore may be disabled or require different permissions. "
                        "Consider using SSH method for restoration."
                    )
                
                if response.status_code != 200:
                    raise PFSenseConnectionError(
                        f"Failed to restore configuration: HTTP {response.status_code}"
                    )
                
                # Check if restoration was successful
                # Look for specific success indicators
                response_lower = response.text.lower()
                
                # Check for explicit success messages
                success_indicators = [
                    'configuration restored successfully',
                    'successfully restored',
                    'restore completed',
                    'configuration has been restored'
                ]
                
                # Check for explicit error messages (more specific patterns)
                error_indicators = [
                    'could not restore',
                    'restore failed',
                    'invalid configuration',
                    'error restoring',
                    'configuration error',
                    'unable to restore',
                    'restoration failed'
                ]
                
                # Check for success first
                for indicator in success_indicators:
                    if indicator in response_lower:
                        logger.info("Successfully restored PFSense configuration via web interface")
                        return True
                
                # Check for specific errors
                for indicator in error_indicators:
                    if indicator in response_lower:
                        # Try to extract the actual error message
                        import re
                        error_match = re.search(r'class=["\']alert[^"\']*alert-danger[^"\']*["\'][^>]*>([^<]+)', response.text)
                        error_detail = error_match.group(1).strip() if error_match else "Unknown error"
                        raise PFSenseConnectionError(
                            f"Configuration restoration failed: {error_detail}"
                        )
                
                # If we got HTTP 200 and no explicit error, assume success
                # PFSense often just redirects back to the page after restore
                logger.info("Configuration restoration completed (no explicit confirmation, assuming success)")
                return True
                    
            except (PFSenseConnectionError, PFSenseAuthenticationError):
                raise
            except requests.exceptions.Timeout:
                retry_count += 1
                if retry_count >= max_retries:
                    raise PFSenseConnectionError(
                        f"Configuration restoration timed out after {max_retries} attempts"
                    )
                logger.warning(f"Restoration timeout, retrying ({retry_count}/{max_retries})...")
            except requests.exceptions.ConnectionError:
                retry_count += 1
                if retry_count >= max_retries:
                    raise PFSenseConnectionError(
                        f"Connection lost during restoration after {max_retries} attempts"
                    )
                logger.warning(f"Connection error during restoration, retrying ({retry_count}/{max_retries})...")
            except Exception as e:
                raise PFSenseConnectionError(
                    f"Error restoring configuration: {str(e)}"
                )
        
        return False
    
    def restore_config_api(self, config: Dict[str, Any], api_token: str = None) -> bool:
        """
        Restore firewall configuration via REST API.
        
        WARNING: API versions ≤2.5.x almost always reboot unless overridden.
        2.6.x respects reboot=false. 2.7.x defaults safer but still dangerous.
        
        Args:
            config: Configuration dictionary to restore
            api_token: API bearer token (optional, uses session auth if not provided)
            
        Returns:
            True if restoration successful
            
        Raises:
            PFSenseConnectionError: If restoration fails
        """
        try:
            # Get raw XML if available
            if '_raw_xml' in config:
                xml_content = config['_raw_xml'].encode('utf-8')
            else:
                xml_content = self._dict_to_pfsense_xml(config)
            
            headers = {}
            if api_token:
                headers['Authorization'] = f'Bearer {api_token}'
            
            # Try REST API endpoint
            files = {
                'config': ('config.xml', BytesIO(xml_content), 'application/xml')
            }
            
            data = {
                'reboot': 'false'  # Try to prevent reboot
            }
            
            response = self.session.post(
                f'{self.host}/api/v1/config/restore',
                files=files,
                data=data,
                headers=headers,
                timeout=self.timeout * 2
            )
            
            if response.status_code == 401:
                raise PFSenseAuthenticationError(
                    "API authentication failed. Please check your API token."
                )
            
            if response.status_code == 403:
                raise PFSenseConnectionError(
                    "HTTP 403 Forbidden - API access denied. "
                    "Ensure the pfSense-api package is installed and configured."
                )
            
            if response.status_code == 404:
                raise PFSenseConnectionError(
                    "API endpoint not found. The pfSense-api package may not be installed."
                )
            
            if response.status_code == 200:
                logger.info("Successfully restored PFSense configuration via API")
                return True
            else:
                raise PFSenseConnectionError(
                    f"API restore failed: HTTP {response.status_code}"
                )
                
        except (PFSenseConnectionError, PFSenseAuthenticationError):
            raise
        except Exception as e:
            raise PFSenseConnectionError(
                f"Error restoring configuration via API: {str(e)}"
            )
    
    def _dict_to_pfsense_xml(self, config: Dict[str, Any]) -> bytes:
        """
        Convert configuration dictionary back to PFSense XML format.
        
        Args:
            config: Configuration dictionary
            
        Returns:
            XML content as bytes
        """
        # Create root element
        root = ET.Element('pfsense')
        
        # Add version if present
        if 'version' in config:
            version_elem = ET.SubElement(root, 'version')
            version_elem.text = str(config['version'])
        
        # Add system section
        if 'system' in config:
            system_elem = ET.SubElement(root, 'system')
            self._dict_to_xml_recursive(config['system'], system_elem)
        
        # Add interfaces section
        if 'interfaces' in config:
            interfaces_elem = ET.SubElement(root, 'interfaces')
            self._dict_to_xml_recursive(config['interfaces'], interfaces_elem)
        
        # Add firewall rules
        if 'firewall' in config and 'rules' in config['firewall']:
            filter_elem = ET.SubElement(root, 'filter')
            for rule in config['firewall']['rules']:
                rule_elem = ET.SubElement(filter_elem, 'rule')
                self._dict_to_xml_recursive(rule, rule_elem)
        
        # Add NAT rules
        if 'firewall' in config and 'nat' in config['firewall']:
            nat_elem = ET.SubElement(root, 'nat')
            self._dict_to_xml_recursive(config['firewall']['nat'], nat_elem)
        
        # Convert to bytes with XML declaration
        xml_str = ET.tostring(root, encoding='utf-8', xml_declaration=True)
        return xml_str
    
    def _dict_to_xml_recursive(self, data: Any, parent: ET.Element):
        """
        Recursively convert dictionary to XML elements.
        
        Args:
            data: Data to convert (dict, list, or primitive)
            parent: Parent XML element
        """
        if isinstance(data, dict):
            for key, value in data.items():
                if key == '@attributes':
                    # Handle attributes
                    for attr_key, attr_value in value.items():
                        parent.set(attr_key, str(attr_value))
                elif isinstance(value, list):
                    # Handle lists - create multiple elements with same tag
                    for item in value:
                        child = ET.SubElement(parent, key)
                        self._dict_to_xml_recursive(item, child)
                elif isinstance(value, dict):
                    child = ET.SubElement(parent, key)
                    self._dict_to_xml_recursive(value, child)
                else:
                    child = ET.SubElement(parent, key)
                    child.text = str(value) if value is not None else ''
        elif isinstance(data, list):
            for item in data:
                self._dict_to_xml_recursive(item, parent)
        else:
            parent.text = str(data) if data is not None else ''
    
    def close(self):
        """Close the session and cleanup resources."""
        if self.session:
            self.session.close()
            logger.info(f"Closed connection to PFSense at {self.host}")
    
    def __enter__(self):
        """Context manager entry."""
        return self
    
    def __exit__(self, exc_type, exc_val, exc_tb):
        """Context manager exit."""
        self.close()
