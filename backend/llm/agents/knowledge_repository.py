"""
Knowledge Repository for Multi-Agent Communication

This module provides a centralized knowledge repository for agents to share information,
hypotheses, and evidence during vulnerability analysis.
"""

import json
import logging
import time
from typing import Dict, List, Any, Optional, Set
from dataclasses import dataclass, field, asdict
import uuid
import re
import os
import threading
from collections import defaultdict
from datetime import datetime

from backend.llm.agents.base import BaseAgent

# Setup logging
logging.basicConfig(level=logging.INFO, format='%(asctime)s - %(name)s - %(levelname)s - %(message)s')
logger = logging.getLogger(__name__)

@dataclass
class Evidence:
    """Evidence for a vulnerability hypothesis."""
    id: str = field(default_factory=lambda: str(uuid.uuid4()))
    content: str = ""
    source: str = ""  # Agent that provided the evidence
    confidence: float = 0.5
    code_references: List[Dict[str, Any]] = field(default_factory=list)
    timestamp: str = field(default_factory=lambda: datetime.now().isoformat())
    metadata: Dict[str, Any] = field(default_factory=dict)

    def to_dict(self):
        return asdict(self)
        
    @classmethod
    def from_dict(cls, data: Dict[str, Any]) -> 'Evidence':
        return cls(**data)

@dataclass
class Hypothesis:
    """Vulnerability hypothesis."""
    id: str = field(default_factory=lambda: str(uuid.uuid4()))
    title: str = ""
    description: str = ""
    vulnerability_type: str = ""
    creator: str = ""  # Agent that created the hypothesis
    confidence: float = 0.0  # 0.0 to 1.0
    status: str = "proposed"  # proposed, investigating, confirmed, rejected
    evidence: List[Evidence] = field(default_factory=list)
    related_hypotheses: List[str] = field(default_factory=list)
    timestamp: float = field(default_factory=time.time)
    metadata: Dict[str, Any] = field(default_factory=dict)

    def to_dict(self):
        d = asdict(self)
        d['evidence'] = [e.to_dict() for e in self.evidence]
        return d
    
    @classmethod
    def from_dict(cls, data: Dict[str, Any]) -> 'Hypothesis':
        evidence_data = data.pop('evidence', [])
        hypothesis = cls(**data)
        hypothesis.evidence = [Evidence.from_dict(e) for e in evidence_data]
        return hypothesis

# ---------------------------------------------------------------------------
# Helper utility
# ---------------------------------------------------------------------------

_normalization_regex = re.compile(r"[^A-Z0-9]+")

def _normalize_vulnerability_type(vuln_type: str) -> str:
    """Return a canonical representation of *vulnerability_type*.

    The normalisation makes comparison and querying reliable across agents
    regardless of differences in capitalisation, spacing or punctuation.
    Example::
        "sql injection"   -> "SQL_INJECTION"
        "   Xss"          -> "XSS"
        "Path-Traversal"  -> "PATH_TRAVERSAL"
    """
    if not vuln_type:
        return "UNKNOWN"
    vuln_type = vuln_type.strip().upper()
    # Replace any non-alphanumeric run with underscore, collapse repeats
    vuln_type = _normalization_regex.sub("_", vuln_type)
    # Remove leading/trailing underscores
    vuln_type = vuln_type.strip("_")
    return vuln_type or "UNKNOWN"


class KnowledgeRepository:
    """
    Central repository for storing and managing vulnerability hypotheses and evidence.
    """
    
    def __init__(self, data_dir: str = "data/agents"):
        """
        Initialize the knowledge repository.
        
        Args:
            data_dir: Directory to save knowledge repository data
        """
        self.hypotheses: Dict[str, Hypothesis] = {}
        self.evidence: Dict[str, Evidence] = {}
        self.agents: Set[str] = set()
        self.tags: Dict[str, List[str]] = {}  # Tag -> list of hypothesis IDs
        self.subscriptions: Dict[str, List[str]] = {}  # Agent -> list of hypothesis IDs
        self.subscribers: Dict[str, List[BaseAgent]] = defaultdict(list)
        self.data_dir = data_dir
        self.filepath = os.path.join(data_dir, "knowledge_repository.json")
        self.lock = threading.RLock()
        self.current_agent_name = None  # Track the current agent name for context
        
        # Ensure data directory exists
        os.makedirs(self.data_dir, exist_ok=True)
        
        self.load()
        
    def register_agent(self, agent_name: str):
        """Register an agent with the repository."""
        self.agents.add(agent_name)
        self.subscriptions[agent_name] = []
        self.current_agent_name = agent_name  # Set the current agent name
        logger.info(f"Agent {agent_name} registered with knowledge repository")
        
    def add_hypothesis(self, hypothesis=None, hypothesis_id=None, title=None, description=None, 
                       vulnerability_type=None, confidence=None, creator=None, metadata=None):
        """
        Add a hypothesis to the repository.
        
        This method supports two calling patterns:
        1. add_hypothesis(hypothesis) - Pass a Hypothesis object
        2. add_hypothesis(hypothesis_id=id, title=title, ...) - Pass individual parameters
        
        Args:
            hypothesis: A Hypothesis object
            hypothesis_id: ID for the new hypothesis (optional)
            title: Title of the hypothesis
            description: Description of the hypothesis
            vulnerability_type: Type of vulnerability
            confidence: Confidence score (0.0 to 1.0)
            creator: Name of the creator agent
            metadata: Additional metadata
            
        Returns:
            Hypothesis ID
        """
                # Handle the case where individual parameters are provided
        if hypothesis is None:
            # Use the current agent as creator if not specified
            if creator is None:
                creator = self.current_agent_name
                
            # Create a new hypothesis from parameters
                        # Ensure vulnerability_type is normalised for consistency
            if vulnerability_type is not None:
                vulnerability_type = _normalize_vulnerability_type(vulnerability_type)

            hypothesis = Hypothesis(
                id=hypothesis_id or str(uuid.uuid4()),
                title=title or "",
                description=description or "",
                vulnerability_type=vulnerability_type or "",
                creator=creator or "",
                confidence=confidence or 0.5,
                status="proposed",
                metadata=metadata or {}
            )
        
        with self.lock:
            self.hypotheses[hypothesis.id] = hypothesis
        
        # Add tags based on vulnerability type
        if hypothesis.vulnerability_type:
            tags = [hypothesis.vulnerability_type]
            # Add additional tags based on vulnerability type
            if "injection" in hypothesis.vulnerability_type.lower():
                tags.append("injection")
            if "xss" in hypothesis.vulnerability_type.lower():
                tags.append("xss")
            if "auth" in hypothesis.vulnerability_type.lower():
                tags.append("auth")
                
            for tag in tags:
                if tag not in self.tags:
                    self.tags[tag] = []
                self.tags[tag].append(hypothesis.id)
        
        logger.info(f"Hypothesis {hypothesis.id} added: {hypothesis.title}")
        self.save()
        return hypothesis.id
    
    def update_hypothesis(self, hypothesis_id: str, updates: Dict[str, Any]) -> bool:
        """
        Update a hypothesis in the repository.
        
        Args:
            hypothesis_id: ID of the hypothesis to update
            updates: Dictionary of fields to update
            
        Returns:
            True if the hypothesis was updated, False otherwise
        """
        with self.lock:
            if hypothesis_id not in self.hypotheses:
                logger.warning(f"Hypothesis {hypothesis_id} not found")
                return False
            
            hypothesis = self.hypotheses[hypothesis_id]
            
            for key, value in updates.items():
                if key == "metadata" and isinstance(value, dict):
                    # Merge new metadata into existing without overwriting other keys
                    if not isinstance(hypothesis.metadata, dict):
                        hypothesis.metadata = {}
                    hypothesis.metadata.update(value)
                elif hasattr(hypothesis, key):
                    setattr(hypothesis, key, value)
            
            logger.info(f"Hypothesis {hypothesis_id} updated")
            self.save()
            return True
    
    def get_hypothesis(self, hypothesis_id: str) -> Optional[Hypothesis]:
        """
        Get a hypothesis from the repository.
        
        Args:
            hypothesis_id: ID of the hypothesis to get
            
        Returns:
            Hypothesis if found, None otherwise
        """
        with self.lock:
            return self.hypotheses.get(hypothesis_id)
    
    def get_all_hypotheses(self) -> List[Hypothesis]:
        """
        Get all hypotheses from the repository.
        
        Returns:
            A list of all hypotheses.
        """
        with self.lock:
            # Return list of dictionaries for safe JSON serialization
            return [h.to_dict() for h in self.hypotheses.values()]
    
    def add_evidence(self, hypothesis_id: str, evidence: Evidence) -> str:
        """
        Add evidence to a hypothesis.
        
        Args:
            hypothesis_id: ID of the hypothesis to add evidence to
            evidence: Evidence to add
            
        Returns:
            Evidence ID
        """
        with self.lock:
            if hypothesis_id not in self.hypotheses:
                logger.warning(f"Hypothesis {hypothesis_id} not found")
                return ""
            
            self.evidence[evidence.id] = evidence
            self.hypotheses[hypothesis_id].evidence.append(evidence)
            
            # Update hypothesis confidence based on evidence
            self._update_hypothesis_confidence(hypothesis_id)
            
            logger.info(f"Evidence {evidence.id} added to hypothesis {hypothesis_id}")
            self.save()
            return evidence.id
    
    def _update_hypothesis_confidence(self, hypothesis_id: str):
        """
        Update the confidence score of a hypothesis based on its evidence.
        
        Args:
            hypothesis_id: ID of the hypothesis to update
        """
        with self.lock:
            if hypothesis_id not in self.hypotheses:
                return
            
            hypothesis = self.hypotheses[hypothesis_id]
            
            if not hypothesis.evidence:
                return
            
            # Simple weighted average of evidence confidence scores
            total_confidence = 0.0
            total_weight = 0.0
            
            for evidence in hypothesis.evidence:
                # Weight can be based on source reliability, recency, etc.
                weight = 1.0
                total_confidence += evidence.confidence * weight
                total_weight += weight
            
            if total_weight > 0:
                hypothesis.confidence = total_confidence / total_weight
    
    def get_evidence(self, evidence_id: str) -> Optional[Evidence]:
        """
        Get evidence from the repository.
        
        Args:
            evidence_id: ID of the evidence to get
            
        Returns:
            Evidence if found, None otherwise
        """
        with self.lock:
            return self.evidence.get(evidence_id)
    
    def get_hypotheses_by_tag(self, tag: str) -> List[Hypothesis]:
        """
        Get hypotheses with a specific tag.
        
        Args:
            tag: Tag to filter by
            
        Returns:
            List of matching hypotheses
        """
        with self.lock:
            if tag not in self.tags:
                return []
            
            return [self.hypotheses[h_id] for h_id in self.tags[tag] if h_id in self.hypotheses]
    
    def get_hypotheses_by_status(self, status: str) -> List[Hypothesis]:
        """
        Get hypotheses with a specific status.
        
        Args:
            status: Status to filter by
            
        Returns:
            List of matching hypotheses
        """
        with self.lock:
            return [h for h in self.hypotheses.values() if h.status == status]
    
    def get_hypotheses_by_confidence(self, min_confidence: float = 0.0, 
                                    max_confidence: float = 1.0) -> List[Hypothesis]:
        """
        Get hypotheses with confidence in the specified range.
        
        Args:
            min_confidence: Minimum confidence score
            max_confidence: Maximum confidence score
            
        Returns:
            List of matching hypotheses
        """
        with self.lock:
            return [h for h in self.hypotheses.values() 
                    if min_confidence <= h.confidence <= max_confidence]
    
    def update_hypothesis_status(self, hypothesis_id: str, status: str, confidence: float = None) -> bool:
        """
        Update the status of a hypothesis and optionally its confidence.
        
        Args:
            hypothesis_id: ID of the hypothesis to update
            status: New status ('proposed', 'investigating', 'confirmed', 'rejected')
            confidence: Optional new confidence score (0.0 to 1.0)
            
        Returns:
            True if the hypothesis was updated, False otherwise
        """
        with self.lock:
            if hypothesis_id not in self.hypotheses:
                logger.warning(f"Hypothesis {hypothesis_id} not found")
                return False
            
            hypothesis = self.hypotheses[hypothesis_id]
            
            # Update status
            old_status = hypothesis.status
            hypothesis.status = status
            
            # Update confidence if provided
            if confidence is not None:
                hypothesis.confidence = max(0.0, min(1.0, confidence))  # Clamp between 0 and 1
            
            logger.info(f"Hypothesis {hypothesis_id} status updated from '{old_status}' to '{status}'")
            
            # Notify subscribers if method exists
            if hasattr(self, '_notify_subscribers'):
                self._notify_subscribers(hypothesis_id, {
                    'event': 'status_update',
                    'hypothesis_id': hypothesis_id,
                    'old_status': old_status,
                    'new_status': status
                })
            
            self.save()
            return True
    
    def _notify_subscribers(self, hypothesis_id: str, event_data: Dict[str, Any]):
        """
        Notify subscribers of changes to a hypothesis.
        
        Args:
            hypothesis_id: ID of the hypothesis that changed
            event_data: Data about the event that occurred
        """
        with self.lock:
            if hypothesis_id not in self.subscribers:
                return
            
            for agent in self.subscribers[hypothesis_id]:
                try:
                    if hasattr(agent, 'on_hypothesis_update'):
                        agent.on_hypothesis_update(event_data)
                except Exception as e:
                    logger.error(f"Error notifying agent about hypothesis update: {e}")
    
    def subscribe_to_hypothesis(self, agent_name_or_hypothesis_id, hypothesis_id=None):
        """
        Subscribe an agent to updates for a specific hypothesis.
        
        This method supports two calling patterns:
        1. subscribe_to_hypothesis(agent_name, hypothesis_id)
        2. subscribe_to_hypothesis(hypothesis_id) - uses the agent's name from the calling context
        
        Args:
            agent_name_or_hypothesis_id: Either the agent name or hypothesis ID
            hypothesis_id: ID of the hypothesis (optional if agent_name_or_hypothesis_id is the hypothesis ID)
            
        Returns:
            True if subscription was successful, False otherwise
        """
        # Determine if we're using the new or old calling pattern
        with self.lock:
            if hypothesis_id is None:
                # New pattern: subscribe_to_hypothesis(hypothesis_id)
                hypothesis_id = agent_name_or_hypothesis_id
                agent_name = self.current_agent_name
            else:
                # Old pattern: subscribe_to_hypothesis(agent_name, hypothesis_id)
                agent_name = agent_name_or_hypothesis_id
            
            if agent_name not in self.agents:
                logger.warning(f"Agent {agent_name} not registered")
                return False
            
            if hypothesis_id not in self.hypotheses:
                logger.warning(f"Hypothesis {hypothesis_id} not found")
                return False
            
            if hypothesis_id not in self.subscriptions[agent_name]:
                self.subscriptions[agent_name].append(hypothesis_id)
                logger.info(f"Agent {agent_name} subscribed to hypothesis {hypothesis_id}")
            
            return True
    
    def get_subscribed_hypotheses(self, agent_name: str) -> List[Hypothesis]:
        """
        Get hypotheses that an agent is subscribed to.
        
        Args:
            agent_name: Name of the agent
            
        Returns:
            List of subscribed hypotheses
        """
        with self.lock:
            if agent_name not in self.agents:
                logger.warning(f"Agent {agent_name} not registered")
                return []
            
            return [self.hypotheses[h_id] for h_id in self.subscriptions[agent_name] 
                    if h_id in self.hypotheses]
    
    def detect_contradictions(self, hypothesis_id: str) -> List[Dict[str, Any]]:
        """
        Detect contradictions in the evidence for a hypothesis.
        
        Args:
            hypothesis_id: ID of the hypothesis to check
            
        Returns:
            List of contradiction details
        """
        with self.lock:
            if hypothesis_id not in self.hypotheses:
                logger.warning(f"Hypothesis {hypothesis_id} not found")
                return []
            
            hypothesis = self.hypotheses[hypothesis_id]
            contradictions = []
            
            # Simple contradiction detection based on confidence thresholds
            # In a real system, this would use more sophisticated techniques
            supporting_evidence = [e for e in hypothesis.evidence if e.confidence >= 0.6]
            contradicting_evidence = [e for e in hypothesis.evidence if e.confidence <= 0.3]
            
            if supporting_evidence and contradicting_evidence:
                for s_evidence in supporting_evidence:
                    for c_evidence in contradicting_evidence:
                        contradictions.append({
                            "supporting_evidence_id": s_evidence.id,
                            "contradicting_evidence_id": c_evidence.id,
                            "confidence_gap": s_evidence.confidence - c_evidence.confidence
                        })
            
            return contradictions
    
    def save(self):
        """
        Save the knowledge repository to a file with atomic write.
        """
        with self.lock:
            try:
                # Create data to save
                data = {
                    "hypotheses": {h_id: h.to_dict() for h_id, h in self.hypotheses.items()},
                    "evidence": {e_id: e.to_dict() for e_id, e in self.evidence.items()}
                }
                
                # Atomic write: write to temp file first, then rename
                temp_filepath = f"{self.filepath}.tmp.{int(time.time())}.{os.getpid()}"
                
                with open(temp_filepath, "w") as f:
                    json.dump(data, f, indent=4)
                
                # Verify the JSON is valid before replacing the original
                with open(temp_filepath, "r") as f:
                    json.load(f)  # This will raise an exception if JSON is invalid
                
                # Atomic rename (on most filesystems)
                os.rename(temp_filepath, self.filepath)
                logger.info(f"Knowledge repository saved to {self.filepath}")
                
            except Exception as e:
                logger.error(f"Error saving knowledge repository: {e}")
                # Clean up temp file if it exists
                if 'temp_filepath' in locals() and os.path.exists(temp_filepath):
                    try:
                        os.remove(temp_filepath)
                    except:
                        pass

    def load(self):
        """
        Load the knowledge repository from a file.
        """
        with self.lock:
            try:
                if os.path.exists(self.filepath):
                    with open(self.filepath, "r") as f:
                        content = f.read()
                        if content.strip():  # Only parse if file has content
                            try:
                                data = json.loads(content)
                                self.hypotheses = {h_id: Hypothesis.from_dict(h_data) for h_id, h_data in data.get("hypotheses", {}).items()}
                                self.evidence = {e_id: Evidence.from_dict(e_data) for e_id, e_data in data.get("evidence", {}).items()}
                                logger.info(f"Knowledge repository loaded from {self.filepath}")
                            except json.JSONDecodeError as json_err:
                                logger.error(f"JSON parsing error in knowledge repository: {json_err}")
                                logger.error(f"File content preview: {content[:500]}...")
                                # Create backup of corrupted file
                                backup_path = f"{self.filepath}.backup.{int(time.time())}"
                                with open(backup_path, "w") as backup_f:
                                    backup_f.write(content)
                                logger.info(f"Corrupted file backed up to {backup_path}")
                                # Initialize with empty repository
                                self._initialize_empty_repository()
                        else:
                            # Empty file, initialize with empty repository
                            self._initialize_empty_repository()
                    logger.info(f"Knowledge repository loaded from {self.filepath}")
            except Exception as e:
                logger.error(f"Error loading knowledge repository: {e}")
                # Initialize with empty repository as fallback
                self._initialize_empty_repository()
    
    def _initialize_empty_repository(self):
        """Initialize an empty knowledge repository."""
        self.hypotheses = {}
        self.evidence = {}
        logger.info("Initialized empty knowledge repository")
    
    def get_summary(self) -> Dict[str, Any]:
        """
        Get a summary of the repository state.
        
        Returns:
            Summary dictionary
        """
        with self.lock:
            confirmed_hypotheses = self.get_hypotheses_by_status("confirmed")
            investigating_hypotheses = self.get_hypotheses_by_status("investigating")
            proposed_hypotheses = self.get_hypotheses_by_status("proposed")
            rejected_hypotheses = self.get_hypotheses_by_status("rejected")
            
            return {
                "total_hypotheses": len(self.hypotheses),
                "total_evidence": len(self.evidence),
                "registered_agents": len(self.agents),
                "status_counts": {
                    "confirmed": len(confirmed_hypotheses),
                    "investigating": len(investigating_hypotheses),
                    "proposed": len(proposed_hypotheses),
                    "rejected": len(rejected_hypotheses)
                },
                "top_hypotheses": [
                    {
                        "id": h.id,
                        "title": h.title,
                        "vulnerability_type": h.vulnerability_type,
                        "confidence": h.confidence,
                        "evidence_count": len(h.evidence)
                    }
                    for h in sorted(
                        [h for h in self.hypotheses.values() if h.status == "confirmed"],
                        key=lambda x: x.confidence,
                        reverse=True
                    )[:5]
                ]
            }
    
    def add_hypotheses_batch(self, hypotheses_data: List[Dict[str, Any]]) -> List[str]:
        """
        Add multiple hypotheses in a single batch operation for better performance.
        
        Args:
            hypotheses_data: List of hypothesis data dictionaries
            
        Returns:
            List of hypothesis IDs
        """
        hypothesis_ids = []
        
        with self.lock:
            for data in hypotheses_data:
                # Use the current agent as creator if not specified
                creator = data.get('creator', self.current_agent_name)
                
                # Ensure vulnerability_type is normalised for consistency
                vulnerability_type = data.get('vulnerability_type')
                if vulnerability_type is not None:
                    vulnerability_type = _normalize_vulnerability_type(vulnerability_type)

                hypothesis = Hypothesis(
                    id=data.get('hypothesis_id') or str(uuid.uuid4()),
                    title=data.get('title', ""),
                    description=data.get('description', ""),
                    vulnerability_type=vulnerability_type or "",
                    creator=creator or "",
                    confidence=data.get('confidence', 0.5),
                    status="proposed",
                    metadata=data.get('metadata', {})
                )
                
                self.hypotheses[hypothesis.id] = hypothesis
                hypothesis_ids.append(hypothesis.id)
                
                # Add tags based on vulnerability type
                if hypothesis.vulnerability_type:
                    tags = [hypothesis.vulnerability_type]
                    # Add additional tags based on vulnerability type
                    if "injection" in hypothesis.vulnerability_type.lower():
                        tags.append("injection")
                    if "xss" in hypothesis.vulnerability_type.lower():
                        tags.append("xss")
                    if "auth" in hypothesis.vulnerability_type.lower():
                        tags.append("auth")
                        
                    for tag in tags:
                        if tag not in self.tags:
                            self.tags[tag] = []
                        self.tags[tag].append(hypothesis.id)
                
                logger.info(f"Hypothesis {hypothesis.id} prepared for batch: {hypothesis.title}")
        
        # Single save operation for all hypotheses
        self.save()
        logger.info(f"Batch added {len(hypothesis_ids)} hypotheses")
        return hypothesis_ids

    def subscribe_agents_batch(self, agent_subscriptions: List[Dict[str, Any]]) -> None:
        """
        Subscribe multiple agents to hypotheses in batch for better performance.
        
        Args:
            agent_subscriptions: List of {'agent_name': str, 'hypothesis_id': str} dictionaries
        """
        with self.lock:
            for subscription in agent_subscriptions:
                agent_name = subscription.get('agent_name')
                hypothesis_id = subscription.get('hypothesis_id')
                
                if not agent_name or not hypothesis_id:
                    continue
                    
                # Register agent if not already registered
                if agent_name not in self.agents:
                    self.agents.add(agent_name)  # Use add() for set
                    self.subscriptions[agent_name] = []  # Initialize subscriptions list
                    logger.info(f"Agent {agent_name} registered with knowledge repository")
                
                # Subscribe to hypothesis
                if hypothesis_id not in self.subscriptions[agent_name]:
                    self.subscriptions[agent_name].append(hypothesis_id)
                    logger.info(f"Agent {agent_name} subscribed to hypothesis {hypothesis_id}")
                
                # Update hypothesis with agent assignment
                if hypothesis_id in self.hypotheses:
                    if 'assigned_agents' not in self.hypotheses[hypothesis_id].metadata:
                        self.hypotheses[hypothesis_id].metadata['assigned_agents'] = []
                    if agent_name not in self.hypotheses[hypothesis_id].metadata['assigned_agents']:
                        self.hypotheses[hypothesis_id].metadata['assigned_agents'].append(agent_name)
                    logger.info(f"Hypothesis {hypothesis_id} updated")
        
        # Single save operation for all subscriptions
        self.save()
        logger.info(f"Batch processed {len(agent_subscriptions)} agent subscriptions")