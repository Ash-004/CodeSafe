# backend/parser/lsp_call_graph.py

import networkx as nx
import subprocess
import json
import threading
import os
import logging
import queue
import time
from typing import Dict, Any, List, Optional, Tuple, Union, Callable
from pathlib import Path
import sys

# Configure logging
logging.basicConfig(level=logging.INFO, format='%(asctime)s - %(levelname)s - %(message)s')
logger = logging.getLogger(__name__) # Define logger at module level

# --- LSP Client Implementation ---

class LspClient:
    """
    Handles communication with a Language Server Protocol (LSP) server
    over stdio using JSON-RPC.
    """
    def __init__(self, project_root: str, server_command: List[str]):
        self.project_root_path = project_root # Store the absolute path string
        self.project_root_uri = Path(project_root).as_uri()
        self.server_command = server_command
        self.process: Optional[subprocess.Popen] = None
        self.request_id = 0
        self._message_queue = queue.Queue()
        self._response_waiters: Dict[int, queue.Queue] = {}
        self._notification_handlers: Dict[str, Callable[[Dict], None]] = {}
        self._reader_thread: Optional[threading.Thread] = None
        self._stderr_thread: Optional[threading.Thread] = None
        self._lock = threading.Lock()
        self._running = False

    def _reader_loop(self):
        """Reads messages from LSP server's stdout."""
        buffer = b""
        while self._running and self.process and self.process.stdout:
            try:
                line = self.process.stdout.readline()
                if not line:
                    logger.info("LSP stdout EOF. Server likely terminated.")
                    break # EOF
                buffer += line

                # Check for Content-Length header
                if line.startswith(b'Content-Length:'):
                    try:
                        length = int(line.split(b':')[1].strip())
                        # Read the blank line separating headers and content
                        self.process.stdout.readline() # Consume the '\r\n'
                        # Read the JSON content
                        content = self.process.stdout.read(length)
                        buffer = b"" # Reset buffer after full message
                        self._handle_message(content.decode('utf-8'))
                    except (IndexError, ValueError, EOFError) as e:
                        logger.error(f"Error parsing LSP message header/content: {e}. Buffer: {buffer!r}")
                        # Attempt to recover or break
                        buffer = b"" # Clear potentially corrupt buffer
                    except Exception as e:
                         logger.exception(f"Unexpected error reading LSP message: {e}")
                         break # Exit loop on unexpected error
                elif line.strip() == b'':
                     # Could be end of headers, potentially ignore if buffer is empty
                     if not buffer.strip(): buffer = b"" # Clear empty lines
                # Handle potential partial reads or malformed messages if necessary

            except Exception as e:
                logger.exception(f"Exception in LSP reader thread: {e}")
                break
        logger.info("LSP reader thread finished.")
        self._running = False # Ensure other threads know we stopped

    def _stderr_loop(self):
        """Reads messages from LSP server's stderr."""
        while self._running and self.process and self.process.stderr:
            try:
                line = self.process.stderr.readline()
                if not line:
                    break # EOF
                logger.warning(f"LSP stderr: {line.decode('utf-8', errors='ignore').strip()}")
            except Exception as e:
                 logger.exception(f"Exception in LSP stderr reader thread: {e}")
                 break
        logger.info("LSP stderr reader thread finished.")

    def _handle_message(self, content: str):
        """Handles a received JSON message."""
        try:
            message = json.loads(content)
            logger.debug(f"LSP Received: {json.dumps(message, indent=2)}")

            if "method" in message: # Notification or Request from server (less common)
                handler = self._notification_handlers.get(message["method"])
                if handler:
                    try:
                        handler(message.get("params"))
                    except Exception as e:
                        logger.exception(f"Error in notification handler for {message['method']}: {e}")
                else:
                    logger.debug(f"Unhandled LSP notification/request: {message['method']}")
            elif "id" in message: # Response
                request_id = message["id"]
                with self._lock:
                    waiter = self._response_waiters.pop(request_id, None)
                if waiter:
                    waiter.put(message)
                else:
                    logger.warning(f"Received response for unknown request ID: {request_id}")

        except json.JSONDecodeError:
            logger.error(f"Failed to decode LSP message JSON: {content}")
        except Exception as e:
            logger.exception(f"Error handling LSP message: {e}")


    def start(self):
        """Starts the LSP server process and communication threads."""
        if self._running:
            logger.warning("LSP client already running.")
            return
        try:
            logger.info(f"Starting LSP server: {' '.join(self.server_command)}")
            # Use PIPE for stdio, handle potential OS differences
            logger.info(f"Current PATH: {os.environ.get('PATH')}") # Log the PATH
            self.process = subprocess.Popen(
                self.server_command,
                stdin=subprocess.PIPE,
                stdout=subprocess.PIPE,
                stderr=subprocess.PIPE,
                cwd=self.project_root_path, # Use the stored absolute path string directly
                bufsize=0 # Unbuffered
            )
            if self.process.poll() is not None:
                 raise RuntimeError(f"LSP server process failed to start. Return code: {self.process.returncode}")

            self._running = True
            self._reader_thread = threading.Thread(target=self._reader_loop, daemon=True)
            self._stderr_thread = threading.Thread(target=self._stderr_loop, daemon=True)
            self._reader_thread.start()
            self._stderr_thread.start()
            logger.info(f"LSP server process started (PID: {self.process.pid}).")

            # Send initialize request
            self.initialize()

        except FileNotFoundError:
             logger.error(f"LSP server command not found: '{self.server_command[0]}'. Make sure it's installed and in PATH.")
             self._running = False
             raise
        except Exception as e:
            logger.exception(f"Failed to start LSP server: {e}")
            self._running = False
            if self.process and self.process.poll() is None:
                 self.process.terminate()
            raise

    def initialize(self):
        """Sends the initialize request and waits for the response."""
        logger.info("Sending LSP initialize request...")
        init_params = {
            "processId": os.getpid(),
            "rootUri": self.project_root_uri,
            "capabilities": { # Define client capabilities - adjust as needed
                 "textDocument": {
                      "synchronization": {"dynamicRegistration": False, "willSave": False, "willSaveWaitUntil": False, "didSave": True},
                      "completion": {"completionItem": {"snippetSupport": True}},
                      "hover": {"contentFormat": ["markdown", "plaintext"]},
                      "definition": {"linkSupport": True},
                      "references": {},
                      "callHierarchy": {"dynamicRegistration": False},
                      "documentSymbol": { # Capability for documentSymbol
                           "symbolKind": {
                               "valueSet": list(range(1, 26)) # Support all known symbol kinds
                           },
                           "hierarchicalDocumentSymbolSupport": True
                       }
                      # Add other capabilities your analysis might need
                 },
                 "workspace": {
                     "didChangeConfiguration": {"dynamicRegistration": False}
                 }
            },
            "trace": "off",
             # Add workspaceFolders if your server requires/prefers it
             "workspaceFolders": [{"uri": self.project_root_uri, "name": Path(self.project_root_uri[len('file://'):]).name}]
        }
        try:
            init_response = self.send_request_sync("initialize", init_params, timeout=15) # Increased timeout for init
            if init_response and "result" in init_response:
                 server_capabilities = init_response["result"].get("capabilities", {})
                 logger.info("LSP Server Initialized. Capabilities received.")
                 # Log specific capabilities if needed
                 logger.debug(f"Server Capabilities: {json.dumps(server_capabilities, indent=2)}")

                 # Send initialized notification (required after receiving initialize response)
                 self.send_notification("initialized", {})
                 logger.info("Sent LSP initialized notification.")

                 # Check for necessary capabilities
                 call_hierarchy_provider = server_capabilities.get('callHierarchyProvider', False)
                 doc_symbol_provider = server_capabilities.get('documentSymbolProvider', False)
                 if not call_hierarchy_provider:
                     logger.warning("LSP Server does NOT support callHierarchyProvider. Graph generation might be limited.")
                 else:
                      logger.info("LSP Server supports callHierarchyProvider.")
                 if not doc_symbol_provider:
                     logger.warning("LSP Server does NOT support documentSymbolProvider. Initial symbol discovery will fail.")
                 else:
                     logger.info("LSP Server supports documentSymbolProvider.")

            else:
                logger.error(f"LSP Initialize failed or returned invalid response: {init_response}")
                raise RuntimeError("LSP Initialize failed")
        except TimeoutError:
             logger.error("Timeout waiting for LSP initialize response.")
             raise
        except Exception as e:
             logger.exception(f"Error during LSP initialization: {e}")
             raise

    def send_request_sync(self, method: str, params: Dict, timeout: int = 10) -> Optional[Dict]:
        """Sends a request and waits for a specific response."""
        if not self._running or not self.process:
            logger.error("LSP client not running, cannot send request.")
            return None

        req_id = -1
        response_queue = queue.Queue(maxsize=1)

        with self._lock:
            self.request_id += 1
            req_id = self.request_id
            self._response_waiters[req_id] = response_queue
            request_json = json.dumps({
                "jsonrpc": "2.0",
                "id": req_id,
                "method": method,
                "params": params
            })
            message = f"Content-Length: {len(request_json)}\r\n\r\n{request_json}"
            logger.debug(f"LSP Sending Request ({req_id}): {method}") # - Params: {json.dumps(params)}")

        try:
            if self.process.stdin:
                self.process.stdin.write(message.encode('utf-8'))
                self.process.stdin.flush()
            else:
                 logger.error("LSP stdin is not available.")
                 with self._lock: self._response_waiters.pop(req_id, None) # Clean up waiter
                 return None
        except OSError as e:
            logger.error(f"Failed to write to LSP stdin: {e}")
            with self._lock: self._response_waiters.pop(req_id, None) # Clean up waiter
            # Consider stopping the client if stdin is broken
            self._running = False
            return None

        try:
            # Wait for the response
            response = response_queue.get(timeout=timeout)
            return response
        except queue.Empty:
            logger.error(f"Timeout waiting for response to request ID {req_id} ({method}) after {timeout}s.")
            # Remove waiter just in case response arrives very late
            with self._lock:
                 self._response_waiters.pop(req_id, None)
            raise TimeoutError(f"Timeout waiting for LSP response to {method}")

    def send_notification(self, method: str, params: Dict):
         """Sends a notification (doesn't expect a response)."""
         if not self._running or not self.process or not self.process.stdin:
            logger.error(f"LSP client not running or stdin unavailable, cannot send notification {method}.")
            return
         try:
            notification_json = json.dumps({
                "jsonrpc": "2.0",
                "method": method,
                "params": params
            })
            message = f"Content-Length: {len(notification_json)}\r\n\r\n{notification_json}"
            logger.debug(f"LSP Sending Notification: {method}")
            self.process.stdin.write(message.encode('utf-8'))
            self.process.stdin.flush()
         except OSError as e:
            logger.error(f"Failed to write notification {method} to LSP stdin: {e}")
            # Consider stopping the client if stdin is broken
            self._running = False


    def register_notification_handler(self, method: str, handler: Callable[[Dict], None]):
         self._notification_handlers[method] = handler

    def shutdown(self):
        """Sends shutdown sequence and terminates the LSP server."""
        if not self._running:
            # logger.info("LSP client already stopped.")
            return
        logger.info("Initiating LSP server shutdown...")
        try:
            if self.process and self.process.poll() is None:
                 # Send shutdown request and wait for response
                 logger.info("Sending LSP shutdown request.")
                 shutdown_resp = self.send_request_sync("shutdown", {}, timeout=5)
                 if shutdown_resp:
                    logger.info("LSP shutdown request acknowledged.")
                 else:
                    logger.warning("Did not receive response to LSP shutdown request.")

                 # Send exit notification (no response expected)
                 logger.info("Sending LSP exit notification.")
                 self.send_notification("exit", {})
                 
                 self._running = False # Set it here, after attempts to send messages
                 time.sleep(0.5) # Give server a moment to exit gracefully

                 # Terminate if still running
                 if self.process.poll() is None:
                     logger.warning("LSP server did not exit gracefully, terminating process.")
                     self.process.terminate()
                     try:
                        self.process.wait(timeout=2)
                     except subprocess.TimeoutExpired:
                         logger.error("LSP server did not terminate, killing.")
                         self.process.kill()
                 else:
                     logger.info("LSP server exited gracefully.")
            else:
                 logger.info("LSP process already terminated.")

        except TimeoutError:
             logger.warning("Timeout during LSP shutdown sequence. Terminating process.")
             if self.process and self.process.poll() is None: self.process.terminate()
        except Exception as e:
            logger.exception(f"Error during LSP shutdown: {e}")
            if self.process and self.process.poll() is None: self.process.terminate() # Ensure termination
        finally:
             # Wait for threads to finish
             if self._reader_thread and self._reader_thread.is_alive():
                 self._reader_thread.join(timeout=1)
             if self._stderr_thread and self._stderr_thread.is_alive():
                 self._stderr_thread.join(timeout=1)
             logger.info("LSP client stopped.")
             self.process = None


# --- LSP Call Graph Generator ---

class LspCallGraphGenerator:
    """
    Builds a call graph by querying a Language Server Protocol (LSP) server.
    Relies on LSP features like call hierarchy or definition/references.
    """
    def __init__(self, project_root: str):
        self.project_root = os.path.abspath(project_root) # Ensure absolute path
        self.graph = nx.DiGraph()
        # Use pyright-langserver for good type analysis. Adjust command as needed.
        # Ensure pyright is installed in the environment where this script runs.
        # Check if node is available, pyright needs it
        node_path = subprocess.run(['where' if sys.platform == 'win32' else 'which', 'node'], capture_output=True, text=True).stdout.strip()
        if not node_path:
             logger.warning("Node.js not found in PATH. Pyright-langserver might fail.")

        self.lsp_server_command = ["pyright-langserver.cmd", "--stdio"] # Try with .cmd
        # self.lsp_server_command = ["pylsp", "--logfile", "/app/output/pylsp.log"] # Alternative: python-lsp-server

        self.lsp_client: Optional[LspClient] = None # Use the real client now
        self.file_uris: Dict[str, str] = {} # Map file path -> LSP URI

    def _start_lsp(self):
        """Starts the LSP server process."""
        try:
            self.lsp_client = LspClient(self.project_root, self.lsp_server_command)
            self.lsp_client.start()
            logger.info("LSP client initialization sequence complete.")
        except Exception as e:
            logger.error(f"Failed to start or initialize LSP server: {e}", exc_info=True)
            self.lsp_client = None # Ensure client is None if start fails

    def _stop_lsp(self):
        """Stops the LSP server process."""
        if self.lsp_client:
            self.lsp_client.shutdown()
            self.lsp_client = None # Clear client after shutdown

    def _get_document_uri(self, file_path: str) -> str:
        """Converts an absolute file path to a file URI."""
        # Ensure the path is absolute first
        if not os.path.isabs(file_path):
             file_path = os.path.abspath(os.path.join(self.project_root, file_path))
        uri = Path(file_path).as_uri()
        self.file_uris[file_path] = uri
        return uri

    def _get_path_from_uri(self, uri: str) -> Optional[str]:
        """Converts a file URI back to an absolute path."""
        if uri.startswith("file:///"):
            # Handle potential differences in path separators (Windows vs Linux)
            # Use pathlib for robustness
            try:
                # For Windows paths like file:///c:/path/to/file
                if sys.platform == "win32" and uri.startswith("file:///c:/"):
                    # Pathlib handles drive letter conversion correctly on Windows
                    return str(Path(uri[len("file://"):]))
                # For Unix paths like file:///path/to/file
                elif sys.platform != "win32":
                     path_str = uri[len("file://"):]
                     return str(Path(f"/{path_str}")) # Ensure leading slash for absolute path
                else: # Handle other Windows URI formats if necessary
                    path_str = uri[len("file://"):]
                    return str(Path(path_str))
            except Exception as e:
                 logger.warning(f"Error converting URI to path with pathlib: {uri}, {e}")
                 # Fallback to simpler string manipulation if Path fails
                 path_str = uri[len("file://"):]
                 if sys.platform == "win32":
                     path_str = path_str.replace('/', '\\')
                 return path_str # May need further normalization

        # Try finding in reverse map if URI format is unexpected
        for path, mapped_uri in self.file_uris.items():
            if mapped_uri == uri:
                return path
        logger.warning(f"Could not convert URI to path: {uri}")
        return None

    def _add_node_if_not_exists(self, node_id: str, **attrs):
        """Adds a node with attributes if it doesn't exist."""
        if not self.graph.has_node(node_id):
            self.graph.add_node(node_id, **attrs)
            logger.debug(f"Added node: {node_id}")
        else:
            # Optionally update existing node attributes if needed
            # Example: Update line number if a better one is found
            # existing_attrs = self.graph.nodes[node_id]
            # updated_attrs = {**existing_attrs, **attrs} # Merge, new attrs overwrite old
            # nx.set_node_attributes(self.graph, {node_id: updated_attrs})
             pass

    def build_graph_via_call_hierarchy(self, files: List[str]) -> nx.DiGraph:
        """Builds the graph primarily using LSP Call Hierarchy feature."""
        if not self.lsp_client:
            logger.error("LSP client not started. Cannot build graph.")
            return self.graph

        logger.info("Building graph using LSP Call Hierarchy...")
        processed_hierarchy_nodes = set() # Avoid redundant hierarchy lookups (uri, name, range_start_line)
        nodes_to_process_queue: List[Dict] = [] # Store LSP CallHierarchyItem objects
        file_symbols: Dict[str, List[Dict]] = {} # Cache symbols per file

        # --- Step 1: Open all documents & Get Symbols --- (Requires real LSP Client)
        logger.info("Opening documents and finding symbols...")
        for file_path in files:
            abs_path = os.path.abspath(os.path.join(self.project_root, file_path))
            uri = self._get_document_uri(abs_path)
            try:
                # Add file node
                self._add_node_if_not_exists(abs_path, label=os.path.relpath(abs_path, self.project_root), type='file', scope='project')
                # Notify LSP server: textDocument/didOpen
                with open(abs_path, 'r', encoding='utf-8', errors='ignore') as f:
                    content = f.read()
                self.lsp_client.send_notification(
                    'textDocument/didOpen',
                    {'textDocument': {'uri': uri, 'languageId': 'python', 'version': 1, 'text': content}}
                )
                # Allow LSP server time to process the file
                time.sleep(0.2) # Adjust sleep time as needed

                # Find initial symbols (functions, methods) in this file
                symbol_response = self.lsp_client.send_request_sync(
                    'textDocument/documentSymbol',
                    {'textDocument': {'uri': uri}},
                    timeout=15 # Symbols can take time
                )
                if symbol_response and 'result' in symbol_response and symbol_response['result']:
                    # Result could be List[DocumentSymbol] or List[SymbolInformation]
                    symbols = symbol_response['result']
                    if symbols and isinstance(symbols[0], dict): # Check if it's list of dicts
                        file_symbols[abs_path] = symbols
                        logger.debug(f"Found {len(symbols)} top-level symbols in {file_path}")
                    else:
                        logger.warning(f"Unexpected symbol format for {file_path}: {symbols}")
                elif symbol_response and 'error' in symbol_response:
                     logger.error(f"LSP error getting symbols for {file_path}: {symbol_response['error']}")
                else:
                     logger.warning(f"No symbols returned or unexpected response for {file_path}. Response: {symbol_response}")

            except FileNotFoundError:
                logger.warning(f"File not found during LSP processing: {file_path}")
            except TimeoutError:
                 logger.warning(f"Timeout getting symbols for {file_path}")
            except Exception as e:
                logger.exception(f"Failed to open or get symbols for document {file_path}: {e}")

        # --- Step 2: Prepare initial call hierarchy items from symbols --- (Requires real LSP Client)
        logger.info("Preparing initial call hierarchy items...")
        # Flatten symbol list if hierarchical
        def flatten_symbols(symbols):
            flat_list = []
            for symbol in symbols:
                flat_list.append(symbol)
                if 'children' in symbol:
                    flat_list.extend(flatten_symbols(symbol['children']))
            return flat_list

        for file_path, symbols_in_file in file_symbols.items():
            uri = self._get_document_uri(file_path)
            flat_symbol_list = flatten_symbols(symbols_in_file)

            for symbol in flat_symbol_list:
                # Focus on Functions (12), Methods (6), Classes (5) - LSP kinds can vary!
                # Pyright uses: Function=12, Method=6, Class=5
                symbol_kind = symbol.get('kind')
                if symbol_kind in [5, 6, 12]:
                    try:
                        # Use selectionRange's start position for prepareCallHierarchy
                        # Fallback to range if selectionRange is missing
                        use_range = symbol.get('selectionRange', symbol.get('range'))
                        if not use_range or 'start' not in use_range:
                             logger.warning(f"Symbol '{symbol.get('name')}' in {file_path} missing range. Skipping hierarchy prep.")
                             continue
                        position = use_range['start']

                        prep_params = {'textDocument': {'uri': uri}, 'position': position}
                        prep_response = self.lsp_client.send_request_sync(
                             'textDocument/prepareCallHierarchy',
                             prep_params,
                             timeout=5
                        )

                        if prep_response and 'result' in prep_response and prep_response['result']:
                            # Response is potentially a list, take the first item
                            initial_item = prep_response["result"]
                            if isinstance(initial_item, list):
                                if not initial_item: continue # Empty list
                                initial_item = initial_item[0]

                            # Basic validation of the item structure
                            if isinstance(initial_item, dict) and 'uri' in initial_item and 'name' in initial_item and 'range' in initial_item:
                                logger.debug(f"Prepared hierarchy for: {initial_item['name']} in {file_path}")
                                nodes_to_process_queue.append(initial_item)
                            else:
                                 logger.warning(f"Invalid item structure in prepareCallHierarchy response for {symbol.get('name')} in {file_path}: {initial_item}")

                        elif prep_response and prep_response.get("result") is None:
                             logger.debug(f"No call hierarchy could be prepared for {symbol.get('name')} at {position} in {file_path}.")
                        elif prep_response and 'error' in prep_response:
                            logger.error(f"LSP error preparing hierarchy for {symbol.get('name')} in {file_path}: {prep_response['error']}")
                        else:
                            logger.warning(f"Could not prepare call hierarchy for {symbol.get('name')} in {file_path}. Response: {prep_response}")

                    except TimeoutError:
                        logger.warning(f"Timeout preparing call hierarchy for {symbol.get('name')} in {file_path}")
                    except Exception as e:
                         logger.exception(f"Error preparing call hierarchy for {symbol.get('name')} in {file_path}: {e}")

        logger.info(f"Starting call hierarchy traversal with {len(nodes_to_process_queue)} initial items.")

        # --- Step 3: Traverse the call hierarchy (BFS) --- (Requires real LSP Client)
        processed_call_edges = set() # To avoid adding duplicate edges

        while nodes_to_process_queue:
            current_item = nodes_to_process_queue.pop(0)
            # Create a unique key including the range to differentiate overloaded methods/functions
            item_key = (
                current_item.get('uri'),
                current_item.get('name'),
                current_item.get('range',{}).get('start',{}).get('line')
            )
            if None in item_key: # Skip if essential info is missing
                 logger.warning(f"Skipping processing item with missing key info: {current_item}")
                 continue

            if item_key in processed_hierarchy_nodes:
                continue
            processed_hierarchy_nodes.add(item_key)

            caller_path = self._get_path_from_uri(current_item['uri'])
            if not caller_path:
                 logger.warning(f"Could not resolve path for caller URI: {current_item['uri']}")
                 continue

            # Generate a more specific node ID
            caller_start_line = current_item['range']['start']['line']
            caller_node_id = f"{caller_path}::{current_item['name']}:{caller_start_line}"
            self._add_node_if_not_exists(
                caller_node_id,
                label=f"{current_item['name']}", # Simplified label
                type='function' if current_item.get('kind') == 12 else 'method' if current_item.get('kind') == 6 else 'class' if current_item.get('kind') == 5 else 'unknown', # Example type mapping
                file=caller_path,
                scope='project' if caller_path.startswith(self.project_root) else 'external',
                start_line=caller_start_line + 1 # 1-based line number
            )

            # Get outgoing calls
            logger.debug(f"Getting outgoing calls for: {caller_node_id}")
            try:
                out_response = self.lsp_client.send_request_sync(
                    'callHierarchy/outgoingCalls',
                    {'item': current_item},
                    timeout=10 # Outgoing calls can take time
                )

                if out_response and out_response.get("result"):
                    for call in out_response["result"]:
                        target_item = call.get('to')
                        if not target_item: continue # Skip if target item is missing

                        target_uri = target_item.get('uri')
                        target_name = target_item.get('name')
                        target_range = target_item.get('range', {}) # Range of the target definition
                        target_start_line = target_range.get('start', {}).get('line', -1)

                        if not target_uri or not target_name:
                            logger.warning(f"Skipping outgoing call with missing target info: {call}")
                            continue

                        target_path = self._get_path_from_uri(target_uri)
                        if not target_path:
                             logger.warning(f"Could not resolve path for target URI: {target_uri}")
                             continue

                        target_node_id = f"{target_path}::{target_name}:{target_start_line}"
                        self._add_node_if_not_exists(
                            target_node_id,
                            label=f"{target_name}",
                            type='function' if target_item.get('kind') == 12 else 'method' if target_item.get('kind') == 6 else 'class' if target_item.get('kind') == 5 else 'unknown',
                            file=target_path,
                            scope='project' if target_path.startswith(self.project_root) else 'external', # Basic scope detection
                            start_line=target_start_line + 1 # 1-based
                        )

                        edge_key = (caller_node_id, target_node_id)
                        if edge_key not in processed_call_edges:
                            # Extract call site line number if available from fromRanges
                            call_line = -1
                            from_ranges = call.get('fromRanges')
                            if from_ranges and isinstance(from_ranges, list) and from_ranges:
                                 call_line = from_ranges[0].get('start', {}).get('line', -1) + 1 # Use first range's start line

                            self.graph.add_edge(caller_node_id, target_node_id, type='calls', source='lsp_call_hierarchy', call_line=call_line)
                            processed_call_edges.add(edge_key)
                            logger.debug(f"Added edge: {caller_node_id} -> {target_node_id} (at line {call_line})")

                        # Add target to queue if not processed and within project scope
                        target_item_key = (target_uri, target_name, target_start_line)
                        if target_item_key not in processed_hierarchy_nodes:
                            if target_path and target_path.startswith(self.project_root):
                                 nodes_to_process_queue.append(target_item)
                            else:
                                 logger.debug(f"Skipping adding external target to queue: {target_node_id}")
                elif out_response and out_response.get("result") is None:
                     logger.debug(f"No outgoing calls found for {caller_node_id}")
                elif out_response and 'error' in out_response:
                    logger.error(f"LSP error getting outgoing calls for {caller_node_id}: {out_response['error']}")
                else:
                     logger.warning(f"Invalid response for outgoingCalls for {caller_node_id}: {out_response}")


            except TimeoutError:
                 logger.warning(f"Timeout getting outgoing calls for: {caller_node_id}")
            except Exception as e:
                 logger.exception(f"Error getting outgoing calls for {caller_node_id}: {e}")


        logger.info(f"LSP Call Hierarchy processing complete. Nodes: {self.graph.number_of_nodes()}, Edges: {self.graph.number_of_edges()}")
        return self.graph

    def build_graph(self, files: List[str]) -> nx.DiGraph:
        """
        Main method to build the call graph using LSP.
        Currently uses the Call Hierarchy approach.
        """
        try:
            self._start_lsp()
            if self.lsp_client:
                self.build_graph_via_call_hierarchy(files)
            else:
                logger.error("LSP client failed to initialize. Cannot build graph.")
        except Exception as e:
            logger.error(f"An error occurred during LSP graph generation: {e}", exc_info=True)
        finally:
            self._stop_lsp()

        # --- Security Enrichment Step (Placeholder) ---
        # TODO: Integrate enrichment logic here. This might involve:
        # 1. Adapting the existing GraphEnricher to work with the LSP-generated node IDs/structure.
        # 2. Iterating through nodes/edges and adding security-relevant attributes based on names, paths, etc.
        logger.info("Security enrichment step skipped in this outline.")

        return self.graph

# --- Example Conceptual Usage ---
if __name__ == '__main__':
    # This is for demonstration if the file is run directly
    # In practice, ScanManager would instantiate and call build_graph
    # Set higher logging level for direct run
    logging.getLogger().setLevel(logging.DEBUG)
    # logger.setLevel(logging.DEBUG) # Incorrect line

    print("Running LSP Call Graph Generator directly")
    print("NOTE: Requires a functional LSP server (e.g., pyright-langserver) installed and accessible.")
    print("Ensure Node.js is also installed and in PATH for pyright.")

    # IMPORTANT: Adjust this path based on where your project is *inside the container* or locally
    # Example: If running locally, point to the root of the cloned 'vulnerable-django-app'
    # Use a relative path assuming the script is run from the workspace root (C:\\CodeSafe)
    project_path_to_analyze = 'vulnerable-django-app'
    # project_path_to_analyze = 'C:\\\\CodeSafe\\\\vulnerable-django-app' # Example local Windows path

    if not os.path.isdir(project_path_to_analyze):
         print(f"ERROR: Project path not found: {project_path_to_analyze}")
         print("Please adjust 'project_path_to_analyze' or run this within the correct environment.")
         sys.exit(1)

    # Find Python files
    python_files = [
        os.path.abspath(os.path.join(root, file)) # Ensure absolute paths
        for root, dirs, files in os.walk(project_path_to_analyze)
        for file in files
        if file.endswith('.py') and '.venv' not in root and '.git' not in root # Basic filtering
    ]
    print(f"Found {len(python_files)} Python files.")
    if not python_files:
         print("No Python files found. Exiting.")
         sys.exit(1)

    # Create generator and build graph
    generator = LspCallGraphGenerator(project_path_to_analyze)
    final_graph = generator.build_graph(python_files) # Pass relative paths if needed, but absolute preferred

    # --- Output ---
    print("\n--- Graph Build Summary ---")
    print(f"Nodes: {final_graph.number_of_nodes()}")
    print(f"Edges: {final_graph.number_of_edges()}")

    # Optional: Save the graph
    # Save to workspace 'output' dir
    output_dir = os.path.join('.', 'output')
    os.makedirs(output_dir, exist_ok=True)
    output_file = os.path.join(output_dir, 'lsp_call_graph_generated.gml')
    try:
        nx.write_gml(final_graph, output_file)
        print(f"\nGraph saved to: {output_file}")
    except Exception as e:
        print(f"\nCould not save graph: {e}") 