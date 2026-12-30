import React, { useCallback, useEffect, useMemo, useRef, useState } from 'react';
import {
  AlertTriangle,
  Bot,
  ChevronDown,
  ChevronRight,
  Cpu,
  Crosshair,
  Maximize2,
  Minimize2,
  PauseCircle,
  PlayCircle,
  RefreshCw,
  Search,
  Shield,
  Terminal,
  Workflow,
  ZoomIn,
  ZoomOut,
} from 'lucide-react';
import type {
  AgentExecutionNode,
  ExecutionEdge,
  ExecutionStepNode,
  SelectedEntity,
  ToolCallRecord,
} from '../../api/types';
import type { ExecutionModelState } from '../../store/runExecutionModel';
import { useLanguage } from '../../i18n/LanguageContext';
import { redactSecretString } from '../../utils/redactSecrets';
import { displayValue } from '../../i18n/displayValue';
import { isSafetyRefused } from '../../utils/isSafetyRefused';
import './CockpitLayout.css';

interface ExecutionCanvasProps {
  model: ExecutionModelState;
  selectedEntity: SelectedEntity | null;
  onSelectEntity: (entity: SelectedEntity) => void;
}

interface NodeRect {
  x: number;
  y: number;
  w: number;
  h: number;
}

interface PositionedNode {
  id: string;
  kind: 'agent' | 'step' | 'tool_call';
  label: string;
  sublabel: string;
  state: string;
  isPlanned: boolean;
  isExecuted: boolean;
  rect: NodeRect;
  agentId: string;
  stepId?: string;
  toolCallId?: string;
}

const ERROR_STATES = new Set(['FAILED', 'TIMEOUT', 'DENIED', 'SAFETY_DENIED', 'BLOCKED']);
const ACTIVE_STATES = new Set(['RUNNING', 'STARTING', 'WAITING_FOR_APPROVAL']);

const OVERVIEW_CARD_W = 236;
const OVERVIEW_CARD_H = 104;
const OVERVIEW_GAP_X = 84;
const OVERVIEW_GAP_Y = 34;
const STAGE_PAD = 32;

const DETAIL_AGENT_W = 228;
const DETAIL_AGENT_H = 96;
const DETAIL_STEP_W = 204;
const DETAIL_STEP_H = 92;
const DETAIL_TOOL_W = 204;
const DETAIL_TOOL_H = 88;
const DETAIL_COL_GAP = 26;
const DETAIL_ROW_GAP = 24;

function getAgentIcon(kind: string) {
  switch (kind) {
    case 'planner':
      return Cpu;
    case 'workflow':
      return Workflow;
    case 'scanner':
      return Shield;
    default:
      return Bot;
  }
}

export const ExecutionCanvas: React.FC<ExecutionCanvasProps> = ({
  model,
  selectedEntity,
  onSelectEntity,
}) => {
  const { lang, t } = useLanguage();
  const vi = lang === 'vi';

  const [viewMode, setViewMode] = useState<'overview' | 'detail'>('overview');
  const [zoom, setZoom] = useState<number>(1);
  const [pan, setPan] = useState<{ x: number; y: number }>({ x: 0, y: 0 });
  const [isPanning, setIsPanning] = useState<boolean>(false);
  const [isFullscreen, setIsFullscreen] = useState<boolean>(false);
  const [motionEnabled, setMotionEnabled] = useState(() => !window.matchMedia?.('(prefers-reduced-motion: reduce)').matches);
  const [nodeSearch, setNodeSearch] = useState<string>('');
  const [collapsedAgents, setCollapsedAgents] = useState<Record<string, boolean>>({});
  const [fitToViewport, setFitToViewport] = useState(true);
  const [compactOverview, setCompactOverview] = useState(false);
  const [jumpTarget, setJumpTarget] = useState<string | null>(null);
  const viewportRef = useRef<HTMLDivElement>(null);
  const touchOrigin = useRef<{ x: number; y: number; panX: number; panY: number } | null>(null);
  const releaseMouse = useRef<(() => void) | null>(null);
  useEffect(() => () => releaseMouse.current?.(), []);
  useEffect(() => {
    const viewport = viewportRef.current;
    if (!viewport) return;
    const update = () => setCompactOverview(viewport.clientWidth > 0 && viewport.clientWidth < 520);
    update();
    if (typeof ResizeObserver === 'undefined') return;
    const observer = new ResizeObserver(update);
    observer.observe(viewport);
    return () => observer.disconnect();
  }, []);

  const panRef = useRef(pan);
  panRef.current = pan;

  useEffect(() => {
    setCollapsedAgents({});
    setNodeSearch('');
    setFitToViewport(true);
    setJumpTarget(null);
  }, [model.runId]);

  // Build ordered agents including any planned-only agents from plannedScope in deterministic canonical slots
  const orderedAgents = useMemo<AgentExecutionNode[]>(() => {
    const existingList: AgentExecutionNode[] = model.agentOrder
      .map((id) => model.agentsById[id])
      .filter(Boolean);
    if (existingList.length === 0) return [];

    const plannedDescriptors: Array<{ id: string; name: string; role: string; kind: AgentExecutionNode['kind'] }> = [];
    const plannedScanners = Array.isArray(model.plannedScope?.external_scanners)
      ? model.plannedScope.external_scanners.filter((name): name is string => typeof name === 'string')
      : [];
    for (const sc of plannedScanners) {
      const candidateId = sc.startsWith('scanner-') ? sc : `scanner-${sc}`;
      if (!plannedDescriptors.some((d) => d.id === candidateId)) {
        plannedDescriptors.push({
          id: candidateId,
          name: `${sc} (Planned)`,
          role: 'Scanner',
          kind: 'scanner',
        });
      }
    }
    if (model.plannedScope?.authenticated_workflow === true && !plannedDescriptors.some((d) => d.id === 'workflow-executor')) {
      plannedDescriptors.push({
        id: 'workflow-executor',
        name: 'Authenticated Workflow (Planned)',
        role: 'Workflow',
        kind: 'workflow',
      });
    }

    const plannedIdSet = new Set(plannedDescriptors.map((d) => d.id));
    const beforePlanned: AgentExecutionNode[] = [];
    const afterPlanned: AgentExecutionNode[] = [];
    let seenPlannedInExisting = false;

    for (const agent of existingList) {
      if (plannedIdSet.has(agent.agent_id)) {
        seenPlannedInExisting = true;
        continue;
      }
      if (seenPlannedInExisting) {
        afterPlanned.push(agent);
      } else {
        beforePlanned.push(agent);
      }
    }

    const plannedResolved: AgentExecutionNode[] = plannedDescriptors.map((desc) => {
      const live = model.agentsById[desc.id];
      if (live) return live;
      return {
        agent_id: desc.id,
        name: desc.name,
        role: desc.role,
        kind: desc.kind,
        state: 'NOT_RUN',
        is_planned: true,
        is_executed: false,
        tool_call_ids: [],
        step_ids: [],
      };
    });

    return [...beforePlanned, ...plannedResolved, ...afterPlanned];
  }, [model.agentOrder, model.agentsById, model.plannedScope]);

  const orderedSteps = useMemo<ExecutionStepNode[]>(
    () => model.stepOrder.map((id) => model.stepsById[id]).filter(Boolean),
    [model.stepOrder, model.stepsById]
  );

  const refusalCallIds = useMemo(() => new Set(Object.values(model.toolCallsById)
    .filter(call => call.tool_name === 'NOT CALLED' || isSafetyRefused(model.stepsById[call.step_id || call.parent_step_id || '']))
    .map(call => call.tool_call_id)), [model.toolCallsById, model.stepsById]);
  const orderedToolCalls = useMemo<ToolCallRecord[]>(
    () => model.toolCallOrder.filter(id => !refusalCallIds.has(id)).map(id => model.toolCallsById[id]).filter(Boolean),
    [model.toolCallOrder, model.toolCallsById, refusalCallIds]
  );

  const orderedEdges = useMemo<ExecutionEdge[]>(
    () => model.edgeOrder.map(id => model.edgesById[id]).filter(edge => edge &&
      ![edge.source, edge.target, edge.tool_call_id ?? ''].some(id => refusalCallIds.has(id))),
    [model.edgeOrder, model.edgesById, refusalCallIds]
  );

  // Purely deterministic structural layout: never depends on state/metrics/duration
  const layout = useMemo(() => {
    const nodes: PositionedNode[] = [];
    const rectById: Record<string, NodeRect> = {};
    const groupToggles: Array<{
      agentId: string;
      x: number;
      y: number;
      collapsed: boolean;
      hasChildren: boolean;
    }> = [];

    let maxX = compactOverview && viewMode === 'overview' ? 0 : 760;
    let maxY = 380;

    if (viewMode === 'overview') {
      orderedAgents.forEach((agent, idx) => {
        const col = idx === 0 || compactOverview ? 0 : 1 + ((idx - 1) % 2);
        const row = compactOverview ? idx : idx === 0 ? 0 : Math.floor((idx - 1) / 2);
        const x = STAGE_PAD + col * (OVERVIEW_CARD_W + OVERVIEW_GAP_X);
        const y = STAGE_PAD + row * (OVERVIEW_CARD_H + OVERVIEW_GAP_Y);
        const rect: NodeRect = { x, y, w: OVERVIEW_CARD_W, h: OVERVIEW_CARD_H };
        rectById[agent.agent_id] = rect;
        nodes.push({
          id: agent.agent_id,
          kind: 'agent',
          label: redactSecretString(agent.name || agent.agent_id),
          sublabel: `${displayValue(agent.kind, lang)} · ${agent.step_ids.length} ${vi ? 'bước' : 'steps'} / ${agent.tool_call_ids.length} ${vi ? 'lần gọi' : 'calls'}`,
          state: orderedSteps.some(step => step.agent_id === agent.agent_id && (isSafetyRefused(step) || ERROR_STATES.has(step.state))) || orderedToolCalls.some(call => call.agent_id === agent.agent_id && ERROR_STATES.has(call.state)) ? 'WARNING' : agent.state || 'UNKNOWN',
          isPlanned: agent.is_planned,
          isExecuted: agent.is_executed,
          rect,
          agentId: agent.agent_id,
        });
        maxX = Math.max(maxX, x + rect.w + STAGE_PAD + 60);
        maxY = Math.max(maxY, y + rect.h + STAGE_PAD);
      });
    } else {
      let laneTop = STAGE_PAD;
      for (const agent of orderedAgents) {
        const isCollapsed = Boolean(collapsedAgents[agent.agent_id]);
        const agentSteps = orderedSteps.filter((s) => s.agent_id === agent.agent_id);
        const agentToolCalls = orderedToolCalls.filter((tc) => tc.agent_id === agent.agent_id);
        const stepIdSet = new Set(agentSteps.map((s) => s.step_id));
        const orphanCalls = agentToolCalls.filter(
          (tc) => !tc.step_id || !stepIdSet.has(tc.step_id)
        );
        const hasChildren = agentSteps.length > 0 || agentToolCalls.length > 0;

        const agentRect: NodeRect = {
          x: STAGE_PAD,
          y: laneTop,
          w: DETAIL_AGENT_W,
          h: DETAIL_AGENT_H,
        };
        rectById[agent.agent_id] = agentRect;
        nodes.push({
          id: agent.agent_id,
          kind: 'agent',
          label: redactSecretString(agent.name || agent.agent_id),
          sublabel: `${displayValue(agent.kind, lang)} · ${agentSteps.length} ${vi ? 'bước' : 'steps'}`,
          state: agentSteps.some(step => isSafetyRefused(step) || ERROR_STATES.has(step.state)) || agentToolCalls.some(call => ERROR_STATES.has(call.state)) ? 'WARNING' : agent.state || 'UNKNOWN',
          isPlanned: agent.is_planned,
          isExecuted: agent.is_executed,
          rect: agentRect,
          agentId: agent.agent_id,
        });

        groupToggles.push({
          agentId: agent.agent_id,
          x: agentRect.x + agentRect.w - 30,
          y: agentRect.y + 8,
          collapsed: isCollapsed,
          hasChildren,
        });

        if (!isCollapsed) {
          let colCursor = 0;
          agentSteps.forEach((step) => {
            const sx = STAGE_PAD + DETAIL_AGENT_W + 44 + colCursor * (DETAIL_STEP_W + DETAIL_COL_GAP);
            const sy = laneTop;
            const sRect: NodeRect = { x: sx, y: sy, w: DETAIL_STEP_W, h: DETAIL_STEP_H };
            rectById[step.step_id] = sRect;
            nodes.push({
              id: step.step_id,
              kind: 'step',
              label: redactSecretString(step.title || step.action_id || step.step_id),
              sublabel: `#${step.iteration} · ${step.action_id || step.step_id}`,
              state: step.state || 'UNKNOWN',
              isPlanned: step.is_planned,
              isExecuted: step.is_executed && !isSafetyRefused(step),
              rect: sRect,
              agentId: agent.agent_id,
              stepId: step.step_id,
            });
            maxX = Math.max(maxX, sx + sRect.w + STAGE_PAD);

            const stepCalls = agentToolCalls.filter((tc) => tc.step_id === step.step_id);
            stepCalls.forEach((tc, tcIdx) => {
              const tx = sx + tcIdx * (DETAIL_TOOL_W + DETAIL_COL_GAP);
              const ty = laneTop + DETAIL_STEP_H + DETAIL_ROW_GAP;
              const tRect: NodeRect = { x: tx, y: ty, w: DETAIL_TOOL_W, h: DETAIL_TOOL_H };
              rectById[tc.tool_call_id] = tRect;
              nodes.push({
                id: tc.tool_call_id,
                kind: 'tool_call',
                label: redactSecretString(tc.tool_name),
                sublabel: `${tc.tool_call_id} · #${tc.attempt}`,
                state: tc.state || 'UNKNOWN',
                isPlanned: tc.is_planned,
                isExecuted: tc.is_executed,
                rect: tRect,
                agentId: agent.agent_id,
                stepId: step.step_id,
                toolCallId: tc.tool_call_id,
              });
              maxX = Math.max(maxX, tx + tRect.w + STAGE_PAD);
            });
            colCursor += Math.max(1, stepCalls.length);
          });

          orphanCalls.forEach((tc, oIdx) => {
            const tx =
              STAGE_PAD +
              DETAIL_AGENT_W +
              44 +
              (colCursor + oIdx) * (DETAIL_TOOL_W + DETAIL_COL_GAP);
            const ty = laneTop + DETAIL_STEP_H + DETAIL_ROW_GAP;
            const tRect: NodeRect = { x: tx, y: ty, w: DETAIL_TOOL_W, h: DETAIL_TOOL_H };
            rectById[tc.tool_call_id] = tRect;
            nodes.push({
              id: tc.tool_call_id,
              kind: 'tool_call',
              label: redactSecretString(tc.tool_name),
              sublabel: `${tc.tool_call_id} · #${tc.attempt}`,
              state: tc.state || 'UNKNOWN',
              isPlanned: tc.is_planned,
              isExecuted: tc.is_executed,
              rect: tRect,
              agentId: agent.agent_id,
              toolCallId: tc.tool_call_id,
            });
            maxX = Math.max(maxX, tx + tRect.w + STAGE_PAD);
          });
        }

        const laneHeight = isCollapsed
          ? DETAIL_AGENT_H + 28
          : DETAIL_STEP_H + DETAIL_ROW_GAP + DETAIL_TOOL_H + 18;
        laneTop += laneHeight;
        maxY = Math.max(maxY, laneTop + STAGE_PAD);
      }
    }

    return { nodes, rectById, groupToggles, stageW: maxX, stageH: maxY };
  }, [orderedAgents, orderedSteps, orderedToolCalls, viewMode, collapsedAgents, compactOverview, lang, vi]);

  // Resolve edge SVG endpoints across Overview and Detail modes
  const resolvedEdges = useMemo(() => {
    const resolveNodeRect = (entityId: string): { rect: NodeRect | null; resolvedId: string } => {
      if (layout.rectById[entityId]) {
        return { rect: layout.rectById[entityId], resolvedId: entityId };
      }
      const tc = model.toolCallsById[entityId];
      if (tc) {
        if (tc.step_id && layout.rectById[tc.step_id]) {
          return { rect: layout.rectById[tc.step_id], resolvedId: tc.step_id };
        }
        if (layout.rectById[tc.agent_id]) {
          return { rect: layout.rectById[tc.agent_id], resolvedId: tc.agent_id };
        }
      }
      const step = model.stepsById[entityId];
      if (step && layout.rectById[step.agent_id]) {
        return { rect: layout.rectById[step.agent_id], resolvedId: step.agent_id };
      }
      return { rect: null, resolvedId: entityId };
    };

    return orderedEdges
      .map((edge, idx) => {
        const src = resolveNodeRect(edge.source);
        const dst = resolveNodeRect(edge.target);
        if (!src.rect) return null;

        let pathD = '';
        let particleX = 0;
        let particleY = 0;

        if (!dst.rect || src.resolvedId === dst.resolvedId) {
          // Self-anchor / artifact anchor (e.g. Overview invoke_tool or produces_evidence)
          const x1 = src.rect.x + src.rect.w;
          const y1 = src.rect.y + 24 + ((idx % 3) * 18);
          const x2 = x1 + 44;
          const y2 = y1 + 18;
          pathD = `M ${x1} ${y1} C ${x1 + 38} ${y1 - 14}, ${x2 + 12} ${y2 + 14}, ${x1} ${y2}`;
          particleX = x1 + 26;
          particleY = (y1 + y2) / 2;
        } else {
          const x1 = src.rect.x + src.rect.w;
          const y1 = src.rect.y + src.rect.h / 2;
          const x2 = dst.rect.x;
          const y2 = dst.rect.y + dst.rect.h / 2;
          const forward = x2 >= x1;
          const sourceX = forward ? x1 : src.rect.x;
          const targetX = forward ? x2 : dst.rect.x + dst.rect.w;
          const dx = Math.min(120, Math.max(16, Math.abs(targetX - sourceX) * 0.45));
          const control1 = Math.max(0, Math.min(layout.stageW, sourceX + (forward ? dx : -dx)));
          const control2 = Math.max(0, Math.min(layout.stageW, targetX + (forward ? -dx : dx)));
          pathD = `M ${sourceX} ${y1} C ${control1} ${y1}, ${control2} ${y2}, ${targetX} ${y2}`;
          particleX = (x1 + x2) / 2;
          particleY = (y1 + y2) / 2;
        }

        const linkedTc = edge.tool_call_id
          ? model.toolCallsById[edge.tool_call_id]
          : model.toolCallsById[edge.target];
        const linkedStep = edge.step_id
          ? model.stepsById[edge.step_id]
          : model.stepsById[edge.target];
        const linkedAgent = model.agentsById[edge.target];
        const isActive = Boolean(
          edge.active ||
            linkedTc?.state === 'RUNNING' ||
            linkedTc?.state === 'STARTING' ||
            linkedStep?.state === 'RUNNING' ||
            (edge.kind === 'delegate' && linkedAgent?.state === 'RUNNING')
        );

        return {
          edge,
          pathD,
          particleX,
          particleY,
          isActive,
        };
      })
      .filter((item): item is NonNullable<typeof item> => item !== null);
  }, [orderedEdges, layout.rectById, model.toolCallsById, model.stepsById, model.agentsById]);

  const searchLower = nodeSearch.trim().toLowerCase();
  const canDrag = (target: EventTarget | null) =>
    !(target instanceof Element && target.closest('[data-testid^="canvas-node-"], [data-testid^="canvas-edge-"], button, input'));

  const handleSurfaceMouseDown = (e: React.MouseEvent<HTMLDivElement>) => {
    if (e.button !== 0 || !canDrag(e.target)) return;
    e.preventDefault();
    releaseMouse.current?.();
    setFitToViewport(false);
    setIsPanning(true);
    const startX = e.clientX;
    const startY = e.clientY;
    const initialPan = { ...panRef.current };

    const handleMove = (moveEv: MouseEvent) => {
      setPan({
        x: initialPan.x + (moveEv.clientX - startX),
        y: initialPan.y + (moveEv.clientY - startY),
      });
    };

    const handleUp = () => {
      document.removeEventListener('mousemove', handleMove);
      document.removeEventListener('mouseup', handleUp);
      setIsPanning(false);
      releaseMouse.current = null;
    };

    releaseMouse.current = handleUp;
    document.addEventListener('mousemove', handleMove);
    document.addEventListener('mouseup', handleUp);
  };

  const handleZoomIn = () => {
    setFitToViewport(false);
    setZoom((prev) => Math.min(2.0, Number((prev + 0.15).toFixed(2))));
  };

  const handleZoomOut = () => {
    setFitToViewport(false);
    setZoom((prev) => Math.max(Math.min(prev, 0.1), Number((prev - 0.15).toFixed(2))));
  };

  const fitCanvas = useCallback(() => {
    const w = viewportRef.current?.clientWidth || 0;
    const h = viewportRef.current?.clientHeight || 0;
    const scale = w && h ? Math.min(1, w / layout.stageW, h / layout.stageH) : 1;
    setZoom(scale);
    setPan({ x: Math.max(0, (w - layout.stageW * scale) / 2), y: Math.max(0, (h - layout.stageH * scale) / 2) });
  }, [layout.stageW, layout.stageH]);

  useEffect(() => {
    if (!fitToViewport || !viewportRef.current) return;
    fitCanvas();
    if (typeof ResizeObserver === 'undefined') return;
    const observer = new ResizeObserver(fitCanvas);
    observer.observe(viewportRef.current);
    return () => observer.disconnect();
  }, [fitCanvas, fitToViewport]);

  useEffect(() => {
    const viewport = viewportRef.current;
    const rect = jumpTarget ? layout.rectById[jumpTarget] : null;
    if (!viewport || !rect) return;
    const scale = Math.max(zoom, 0.85);
    setZoom(scale);
    setPan({
      x: (viewport.clientWidth - rect.w * scale) / 2 - rect.x * scale,
      y: (viewport.clientHeight - rect.h * scale) / 2 - rect.y * scale,
    });
    setJumpTarget(null);
  }, [jumpTarget, layout.rectById, zoom]);

  const handleJumpToActive = () => {
    const activeCall = orderedToolCalls.find((tc) => ACTIVE_STATES.has(tc.state));
    if (activeCall) {
      setFitToViewport(false);
      setJumpTarget(activeCall.tool_call_id);
      setViewMode('detail');
      setCollapsedAgents((prev) => ({ ...prev, [activeCall.agent_id]: false }));
      onSelectEntity({
        kind: 'tool_call',
        id: activeCall.tool_call_id,
        context: {
          agentId: activeCall.agent_id,
          stepId: activeCall.step_id ?? undefined,
          toolCallId: activeCall.tool_call_id,
        },
      });
      return;
    }
    const activeStep = orderedSteps.find((s) => ACTIVE_STATES.has(s.state));
    if (activeStep) {
      setFitToViewport(false);
      setJumpTarget(activeStep.step_id);
      setViewMode('detail');
      setCollapsedAgents((prev) => ({ ...prev, [activeStep.agent_id]: false }));
      onSelectEntity({
        kind: 'step',
        id: activeStep.step_id,
        context: { agentId: activeStep.agent_id, stepId: activeStep.step_id },
      });
      return;
    }
    const activeAgent = orderedAgents.find((a) => ACTIVE_STATES.has(a.state));
    if (activeAgent) {
      setFitToViewport(false);
      setJumpTarget(activeAgent.agent_id);
      onSelectEntity({
        kind: 'agent',
        id: activeAgent.agent_id,
        context: { agentId: activeAgent.agent_id },
      });
    }
  };

  const handleJumpToError = () => {
    const errCall = orderedToolCalls.find((tc) => ERROR_STATES.has(tc.state));
    if (errCall) {
      setFitToViewport(false);
      setJumpTarget(errCall.tool_call_id);
      setViewMode('detail');
      setCollapsedAgents((prev) => ({ ...prev, [errCall.agent_id]: false }));
      onSelectEntity({
        kind: 'tool_call',
        id: errCall.tool_call_id,
        context: {
          agentId: errCall.agent_id,
          stepId: errCall.step_id ?? undefined,
          toolCallId: errCall.tool_call_id,
        },
      });
      return;
    }
    const errStep = orderedSteps.find((s) => ERROR_STATES.has(s.state));
    if (errStep) {
      setFitToViewport(false);
      setJumpTarget(errStep.step_id);
      setViewMode('detail');
      setCollapsedAgents((prev) => ({ ...prev, [errStep.agent_id]: false }));
      onSelectEntity({
        kind: 'step',
        id: errStep.step_id,
        context: { agentId: errStep.agent_id, stepId: errStep.step_id },
      });
      return;
    }
    const errAgent = orderedAgents.find((a) => ERROR_STATES.has(a.state));
    if (errAgent) {
      setFitToViewport(false);
      setJumpTarget(errAgent.agent_id);
      onSelectEntity({
        kind: 'agent',
        id: errAgent.agent_id,
        context: { agentId: errAgent.agent_id },
      });
    }
  };

  return (
    <div
      className={`exec-canvas-dark ec-canvas-root ${isFullscreen ? 'ec-fullscreen' : ''} ${
        motionEnabled ? '' : 'ec-motion-off'
      }`}
      data-pan-x={String(pan.x)}
      data-pan-y={String(pan.y)}
      data-zoom={zoom.toFixed(2)}
      data-fullscreen={String(isFullscreen)}
      data-mode={viewMode}
      onKeyDown={(e) => { if (e.key === 'Escape') setIsFullscreen(false); }}
    >
      {/* Toolbar */}
      <div className="ec-toolbar">
        <div className="ec-toolbar-group">
          <button
            type="button"
            aria-pressed={viewMode === 'overview'}
            onClick={() => setViewMode('overview')}
            className={`ec-btn ${viewMode === 'overview' ? 'ec-btn-active' : ''}`}
          >
            {t.canvasOverview}
          </button>
          <button
            type="button"
            aria-pressed={viewMode === 'detail'}
            onClick={() => setViewMode('detail')}
            className={`ec-btn ${viewMode === 'detail' ? 'ec-btn-active' : ''}`}
          >
            {t.canvasDetail}
          </button>

          <button
            type="button"
            aria-label={t.canvasZoomIn}
            title={t.canvasZoomIn}
            onClick={handleZoomIn}
            className="ec-btn"
          >
            <ZoomIn className="w-3.5 h-3.5" />
          </button>
          <span className="ec-zoom-readout">{Math.round(zoom * 100)}%</span>
          <button
            type="button"
            aria-label={t.canvasZoomOut}
            title={t.canvasZoomOut}
            onClick={handleZoomOut}
            className="ec-btn"
          >
            <ZoomOut className="w-3.5 h-3.5" />
          </button>
          <button
            type="button"
            aria-label={t.canvasFitView}
            title={t.canvasFitView}
            onClick={() => { setFitToViewport(true); fitCanvas(); }}
            className="ec-btn"
          >
            <RefreshCw className="w-3.5 h-3.5" />
            <span>{t.canvasFitView}</span>
          </button>
          <button
            type="button"
            aria-label={t.canvasFullscreen}
            aria-pressed={isFullscreen}
            title={t.canvasFullscreen}
            onClick={() => setIsFullscreen((prev) => !prev)}
            className={`ec-btn ${isFullscreen ? 'ec-btn-active' : ''}`}
          >
            {isFullscreen ? (
              <Minimize2 className="w-3.5 h-3.5" />
            ) : (
              <Maximize2 className="w-3.5 h-3.5" />
            )}
          </button>
        </div>

        <div className="ec-toolbar-group">
          <div className="relative inline-flex items-center">
            <Search className="w-3.5 h-3.5 ec-muted mr-1" />
            <input
              type="text"
              aria-label={t.canvasSearchNode}
              placeholder={t.canvasSearchPlaceholder}
              value={nodeSearch}
              onChange={(e) => setNodeSearch(e.target.value)}
              className="ec-input"
            />
          </div>

          <button type="button" aria-label={t.canvasJumpToActive} onClick={handleJumpToActive} className="ec-btn">
            <Crosshair className="w-3.5 h-3.5" />
            <span>{t.canvasJumpToActive}</span>
          </button>

          <button type="button" aria-label={t.canvasJumpToError} onClick={handleJumpToError} className="ec-btn ec-btn-error">
            <AlertTriangle className="w-3.5 h-3.5" />
            <span>{t.canvasJumpToError}</span>
          </button>

          <button
            type="button"
            aria-label={t.canvasToggleMotion}
            aria-pressed={motionEnabled}
            onClick={() => setMotionEnabled((prev) => !prev)}
            className={`ec-btn ${motionEnabled ? 'ec-btn-active' : ''}`}
          >
            {motionEnabled ? (
              <PauseCircle className="w-3.5 h-3.5" />
            ) : (
              <PlayCircle className="w-3.5 h-3.5" />
            )}
          </button>
        </div>
      </div>

      {/* Legend Bar */}
      <div className="ec-legend">
        <span className="font-semibold ec-ink">{t.canvasLegend}</span>
        <span className="ec-legend-item">
          <span
            style={{
              width: 10,
              height: 10,
              borderRadius: 3,
              border: '1.5px solid #10b981',
              display: 'inline-block',
            }}
          />
          <span>{vi ? 'Đã chạy' : 'Executed'}</span>
        </span>
        <span className="ec-legend-item">
          <span
            style={{
              width: 10,
              height: 10,
              borderRadius: 3,
              border: '1.5px dashed #64748b',
              display: 'inline-block',
            }}
          />
          <span>{vi ? 'Dự kiến / Chưa chạy' : 'Planned / Not Run'}</span>
        </span>
        <span className="ec-legend-item">
          <span
            style={{
              width: 10,
              height: 10,
              borderRadius: 3,
              border: '1.5px solid #38bdf8',
              display: 'inline-block',
            }}
          />
          <span>{vi ? 'Đang chạy' : 'Active'}</span>
        </span>
        <span className="ec-legend-item">
          <span
            style={{
              width: 10,
              height: 10,
              borderRadius: 3,
              border: '1.5px solid #f43f5e',
              display: 'inline-block',
            }}
          />
          <span>{vi ? 'Lỗi / Từ chối' : 'Error / Denied'}</span>
        </span>
        <span className="ec-legend-item">
          <span style={{ width: 16, height: 2, backgroundColor: '#60a5fa', display: 'inline-block' }} />
          <span>{displayValue('delegate', lang)}</span>
        </span>
        <span className="ec-legend-item">
          <span style={{ width: 16, height: 2, backgroundColor: '#22d3ee', display: 'inline-block' }} />
          <span>{displayValue('invoke_tool', lang)}</span>
        </span>
        <span className="ec-legend-item">
          <span style={{ width: 16, height: 2, backgroundColor: '#a78bfa', display: 'inline-block' }} />
          <span>{displayValue('depends_on', lang)}</span>
        </span>
        <span className="ec-legend-item">
          <span style={{ width: 16, height: 2, backgroundColor: '#34d399', display: 'inline-block' }} />
          <span>{displayValue('produces_evidence', lang)}</span>
        </span>
      </div>

      {/* Pan/Zoom Viewport */}
      <div
        data-testid="canvas-pan-surface"
        ref={viewportRef}
        tabIndex={0}
        aria-label={vi ? 'Di chuyển sơ đồ bằng các phím mũi tên' : 'Pan the graph with the arrow keys'}
        data-pan-x={String(pan.x)}
        data-pan-y={String(pan.y)}
        data-zoom={zoom.toFixed(2)}
        onMouseDown={handleSurfaceMouseDown}
        onPointerDown={(e) => {
          if (e.pointerType === 'mouse' || !e.isPrimary || !canDrag(e.target)) return;
          e.currentTarget.setPointerCapture(e.pointerId);
          touchOrigin.current = { x: e.clientX, y: e.clientY, panX: pan.x, panY: pan.y };
          setFitToViewport(false);
          setIsPanning(true);
        }}
        onPointerMove={(e) => {
          const start = touchOrigin.current;
          if (start && e.isPrimary) setPan({ x: start.panX + e.clientX - start.x, y: start.panY + e.clientY - start.y });
        }}
        onLostPointerCapture={() => { touchOrigin.current = null; setIsPanning(false); }}
        onKeyDown={(e) => {
          if (e.target !== e.currentTarget || !['ArrowLeft', 'ArrowRight', 'ArrowUp', 'ArrowDown'].includes(e.key)) return;
          e.preventDefault();
          setFitToViewport(false);
          const dx = e.key === 'ArrowLeft' ? 48 : e.key === 'ArrowRight' ? -48 : 0;
          const dy = e.key === 'ArrowUp' ? 48 : e.key === 'ArrowDown' ? -48 : 0;
          setPan((previous) => ({ x: previous.x + dx, y: previous.y + dy }));
        }}
        className={`ec-viewport ${isPanning ? 'is-panning' : ''}`}
      >
        {orderedAgents.length === 0 && orderedSteps.length === 0 && orderedToolCalls.length === 0 ? (
          <div className="py-16 text-center text-sm ec-muted font-mono">
            {vi
              ? 'Chưa có dữ liệu thực thi cho phiên này.'
              : 'No execution nodes recorded for this run yet.'}
          </div>
        ) : (
          <div
            className="ec-stage"
            style={{
              width: `${layout.stageW}px`,
              height: `${layout.stageH}px`,
              transform: `translate(${pan.x}px, ${pan.y}px) scale(${zoom})`,
            }}
          >
            {/* Directed SVG Edges */}
            <svg
              className="ec-svg-layer"
              width={layout.stageW}
              height={layout.stageH}
              viewBox={`0 0 ${layout.stageW} ${layout.stageH}`}
            >
              <defs>
                <marker
                  id="ec-arrow"
                  viewBox="0 0 10 10"
                  refX="8"
                  refY="5"
                  markerWidth="6"
                  markerHeight="6"
                  orient="auto-start-reverse"
                >
                  <path d="M 0 1 L 10 5 L 0 9 z" fill="#64748b" />
                </marker>
              </defs>
              {resolvedEdges.map(({ edge, pathD, particleX, particleY, isActive }) => {
                const isSelected =
                  selectedEntity?.kind === 'edge' && selectedEntity.id === edge.edge_id;
                const selectEdge = () => onSelectEntity({
                  kind: 'edge', id: edge.edge_id,
                  context: { stepId: edge.step_id ?? undefined, toolCallId: edge.tool_call_id ?? undefined },
                });
                return (
                  <g
                    key={edge.edge_id}
                    data-testid={`canvas-edge-${edge.edge_id}`}
                    data-edge-kind={edge.kind}
                    data-active={String(isActive)}
                    role="button"
                    tabIndex={0}
                    aria-label={`${edge.source} → ${edge.target} · ${redactSecretString(edge.label)}`}
                    aria-pressed={isSelected}
                    onKeyDown={(e) => {
                      if (e.key === 'Enter' || e.key === ' ') { e.preventDefault(); selectEdge(); }
                    }}
                    onClick={(e) => {
                      e.stopPropagation();
                      selectEdge();
                    }}
                  >
                    <path d={pathD} className="ec-edge-hit" />
                    <path
                      d={pathD}
                      markerEnd="url(#ec-arrow)"
                      className={`ec-edge-path ec-edge-${edge.kind} ${
                        isActive ? 'ec-edge-active' : ''
                      } ${isSelected ? 'ec-edge-selected' : ''}`}
                    />
                    {isActive && motionEnabled && (
                      <circle cx={particleX} cy={particleY} r="4" className="ec-edge-particle" />
                    )}
                  </g>
                );
              })}
            </svg>

            {/* Nodes */}
            {layout.nodes.map((node) => {
              const isSelected =
                selectedEntity?.kind === node.kind && selectedEntity.id === node.id;
              const isActive =
                node.state === 'RUNNING' || node.state === 'STARTING';
              const isError = ERROR_STATES.has(node.state);
              const isPlannedOnly = node.isPlanned && !node.isExecuted;
              const matchesSearch =
                !searchLower ||
                node.id.toLowerCase().includes(searchLower) ||
                node.label.toLowerCase().includes(searchLower) ||
                node.sublabel.toLowerCase().includes(searchLower);

              const Icon =
                node.kind === 'agent'
                  ? getAgentIcon(model.agentsById[node.id]?.kind || 'orchestrator')
                  : node.kind === 'tool_call'
                  ? Terminal
                  : Workflow;

              return (
                <button
                  key={node.id}
                  type="button"
                  data-testid={`canvas-node-${node.id}`}
                  data-entity-kind={node.kind}
                  data-state={node.state}
                  data-executed={String(node.isExecuted)}
                  data-active={String(isActive)}
                  data-selected={String(isSelected)}
                  aria-pressed={isSelected}
                  onClick={(e) => {
                    e.stopPropagation();
                    onSelectEntity({
                      kind: node.kind,
                      id: node.id,
                      context: {
                        agentId: node.agentId,
                        stepId: node.stepId,
                        toolCallId: node.toolCallId,
                      },
                    });
                  }}
                  style={{
                    left: `${node.rect.x}px`,
                    top: `${node.rect.y}px`,
                    width: `${node.rect.w}px`,
                    height: `${node.rect.h}px`,
                  }}
                  className={`ec-node ec-node-${
                    node.kind === 'tool_call' ? 'tool' : node.kind
                  } ${isPlannedOnly ? 'ec-node-planned' : node.isExecuted ? 'ec-node-executed' : ''} ${
                    isActive ? 'ec-node-active' : ''
                  } ${isError ? 'ec-node-error' : ''} ${isSelected ? 'ec-node-selected' : ''} ${
                    searchLower ? (matchesSearch ? 'ec-node-match' : 'ec-node-dimmed') : ''
                  }`}
                >
                  <div className="flex items-center justify-between gap-1.5 w-full min-w-0">
                    <span className="inline-flex items-center gap-1.5 min-w-0">
                      <Icon className="w-3.5 h-3.5 shrink-0" style={{ color: '#60a5fa' }} />
                      <span className="ec-node-title">{node.label}</span>
                    </span>
                  </div>
                  <div className="ec-node-meta">{node.sublabel}</div>
                  <div className="flex items-center justify-between gap-1 w-full">
                    <span className={`ec-state-badge ec-state-${node.state}`}>
                      {displayValue(node.state, lang)}
                    </span>
                    <span className="ec-node-meta">
                      {displayValue(isPlannedOnly ? 'PLANNED' : node.isExecuted ? 'EXECUTED' : '', lang)}
                    </span>
                  </div>
                </button>
              );
            })}

            {/* Detail Mode Group Collapse/Expand Buttons (siblings, never nested inside node button) */}
            {viewMode === 'detail' &&
              layout.groupToggles.map((grp) =>
                grp.hasChildren ? (
                  <button
                    key={`toggle-${grp.agentId}`}
                    type="button"
                    aria-expanded={!grp.collapsed}
                    aria-label={`${
                      grp.collapsed ? t.canvasExpandGroup : t.canvasCollapseGroup
                    } ${grp.agentId}`}
                    onClick={(e) => {
                      e.stopPropagation();
                      setCollapsedAgents((prev) => ({
                        ...prev,
                        [grp.agentId]: !prev[grp.agentId],
                      }));
                    }}
                    style={{ left: `${grp.x}px`, top: `${grp.y}px` }}
                    className="ec-collapse-btn"
                  >
                    {grp.collapsed ? (
                      <ChevronRight className="w-3.5 h-3.5" />
                    ) : (
                      <ChevronDown className="w-3.5 h-3.5" />
                    )}
                  </button>
                ) : null
              )}
          </div>
        )}
      </div>
    </div>
  );
};
