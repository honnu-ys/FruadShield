import { useMemo, useState } from 'react';
import { AlertTriangle, Info } from 'lucide-react';
import type { FundTokenTraceGraph, TraceGraphEdge, TraceGraphNode } from '../types/fraud';

interface FundTokenGraphSvgProps {
  graph: FundTokenTraceGraph;
}

export function formatMinorMoney(minor: number, currency = 'INR'): string {
  const major = minor / 100;
  try {
    return new Intl.NumberFormat('en-IN', {
      style: 'currency',
      currency,
      minimumFractionDigits: minor % 100 === 0 ? 0 : 2,
      maximumFractionDigits: 2,
    }).format(major);
  } catch {
    return `${currency} ${major.toFixed(2)}`;
  }
}

export function FundTokenGraphSvg({ graph }: FundTokenGraphSvgProps) {
  const [selectedEdge, setSelectedEdge] = useState<TraceGraphEdge | null>(null);
  const [selectedNode, setSelectedNode] = useState<TraceGraphNode | null>(null);

  const layout = useMemo(() => {
    const depth = new Map<string, number>();
    const sourceNode = graph.nodes.find((n) => n.kind === 'SOURCE') || graph.nodes[0];
    if (sourceNode) depth.set(sourceNode.id, 0);

    // Relax hop depths up to node count
    for (let i = 0; i < graph.nodes.length + 2; i++) {
      for (const edge of graph.edges) {
        const dFrom = depth.get(edge.from_alias);
        if (dFrom !== undefined) {
          const prevTo = depth.get(edge.to_alias);
          if (prevTo === undefined || prevTo < dFrom + 1) {
            depth.set(edge.to_alias, dFrom + 1);
          }
        }
      }
    }

    const columns = new Map<number, TraceGraphNode[]>();
    for (const node of graph.nodes) {
      const col = depth.get(node.id) ?? 1;
      const list = columns.get(col) || [];
      list.push(node);
      columns.set(col, list);
    }

    const colCount = Math.max(1, ...Array.from(columns.keys()).map((k) => k + 1));
    const maxRows = Math.max(1, ...Array.from(columns.values()).map((arr) => arr.length));
    const width = Math.max(760, colCount * 260);
    const height = Math.max(280, maxRows * 130 + 60);

    const positions = new Map<string, { x: number; y: number }>();
    for (const [colIdx, list] of columns.entries()) {
      const x = 110 + colIdx * ((width - 220) / Math.max(1, colCount - 1));
      const rowStep = height / (list.length + 1);
      list.forEach((node, rowIdx) => {
        positions.set(node.id, { x, y: rowStep * (rowIdx + 1) });
      });
    }

    return { width, height, positions };
  }, [graph]);

  const edgeColor = (edge: TraceGraphEdge) => {
    if (edge.reversed || edge.attribution_type === 'REVERSAL') return '#9299A5';
    if (edge.attribution_type === 'CASH_OUT') return '#FF704D';
    if (edge.attribution_type === 'INFERRED') return '#F5B749';
    return '#83D6C5';
  };

  return (
    <div className="space-y-4">
      <div className="flex flex-wrap items-center justify-between gap-3 text-xs">
        <div className="flex flex-wrap items-center gap-4 font-mono text-[11px]">
          <span className="text-[#83D6C5]">Observed Transfer</span>
          <span className="text-[#F5B749]">Inferred (Mixed Funds)</span>
          <span className="text-[#FF704D]">Recorded Cash-Out</span>
          <span className="text-[#9299A5]">Reversal / Unverified</span>
        </div>
        <span className="font-mono text-[11px] text-[#9299A5]">
          Rule: {graph.allocation_rule}
        </span>
      </div>

      <div className="overflow-x-auto rounded-lg border border-[#252B35] bg-[#101319] p-3">
        <svg
          viewBox={`0 0 ${layout.width} ${layout.height}`}
          className="h-auto w-full min-w-[640px]"
          role="img"
          aria-label="Permanent Fund Token trace graph showing pseudonymous accounts and transfer attribution"
        >
          <defs>
            <marker id="arrow-mint" viewBox="0 0 10 10" refX="9" refY="5" markerWidth="6" markerHeight="6" orient="auto-start-reverse">
              <path d="M 0 1 L 10 5 L 0 9 z" fill="#83D6C5" />
            </marker>
            <marker id="arrow-amber" viewBox="0 0 10 10" refX="9" refY="5" markerWidth="6" markerHeight="6" orient="auto-start-reverse">
              <path d="M 0 1 L 10 5 L 0 9 z" fill="#F5B749" />
            </marker>
            <marker id="arrow-coral" viewBox="0 0 10 10" refX="9" refY="5" markerWidth="6" markerHeight="6" orient="auto-start-reverse">
              <path d="M 0 1 L 10 5 L 0 9 z" fill="#FF704D" />
            </marker>
            <marker id="arrow-grey" viewBox="0 0 10 10" refX="9" refY="5" markerWidth="6" markerHeight="6" orient="auto-start-reverse">
              <path d="M 0 1 L 10 5 L 0 9 z" fill="#9299A5" />
            </marker>
          </defs>

          {/* Edges */}
          {graph.edges.map((edge, idx) => {
            const p1 = layout.positions.get(edge.from_alias);
            const p2 = layout.positions.get(edge.to_alias);
            if (!p1 || !p2) return null;

            const startX = p1.x + 84;
            const endX = p2.x - 86;
            const midX = (startX + endX) / 2;
            const midY = (p1.y + p2.y) / 2 - (idx % 2 === 0 ? 12 : -12);
            const stroke = edgeColor(edge);
            const marker =
              edge.attribution_type === 'CASH_OUT'
                ? 'url(#arrow-coral)'
                : edge.attribution_type === 'INFERRED'
                  ? 'url(#arrow-amber)'
                  : edge.attribution_type === 'REVERSAL'
                    ? 'url(#arrow-grey)'
                    : 'url(#arrow-mint)';

            return (
              <g
                key={edge.txn_ref}
                onClick={() => {
                  setSelectedEdge(edge);
                  setSelectedNode(null);
                }}
                className="cursor-pointer"
              >
                <path
                  d={`M ${startX} ${p1.y} Q ${midX} ${midY} ${endX} ${p2.y}`}
                  fill="none"
                  stroke={stroke}
                  strokeWidth={selectedEdge?.txn_ref === edge.txn_ref ? 3 : 2}
                  strokeDasharray={edge.attribution_type === 'INFERRED' ? '6 4' : edge.attribution_type === 'REVERSAL' ? '3 3' : undefined}
                  markerEnd={marker}
                />
                <rect
                  x={midX - 78}
                  y={midY - 18}
                  width={156}
                  height={32}
                  rx={5}
                  fill="#171B22"
                  stroke={stroke}
                  strokeOpacity={0.65}
                />
                <text
                  x={midX}
                  y={midY - 4}
                  textAnchor="middle"
                  fill="#E9E4D9"
                  fontSize="10"
                  fontFamily="JetBrains Mono, monospace"
                >
                  {formatMinorMoney(edge.attributed_minor, graph.currency)} attr
                </text>
                <text
                  x={midX}
                  y={midY + 8}
                  textAnchor="middle"
                  fill="#9299A5"
                  fontSize="9"
                  fontFamily="JetBrains Mono, monospace"
                >
                  rec {formatMinorMoney(edge.recorded_amount_minor, graph.currency)} · {edge.attribution_type}
                </text>
              </g>
            );
          })}

          {/* Nodes */}
          {graph.nodes.map((node) => {
            const pos = layout.positions.get(node.id);
            if (!pos) return null;
            const border =
              node.kind === 'CASH_OUT'
                ? '#FF704D'
                : node.kind === 'SOURCE'
                  ? '#83D6C5'
                  : node.is_mixed
                    ? '#F5B749'
                    : '#252B35';

            return (
              <g
                key={node.id}
                transform={`translate(${pos.x - 82}, ${pos.y - 32})`}
                onClick={() => {
                  setSelectedNode(node);
                  setSelectedEdge(null);
                }}
                className="cursor-pointer"
              >
                <rect
                  width={164}
                  height={64}
                  rx={8}
                  fill="#171B22"
                  stroke={border}
                  strokeWidth={selectedNode?.id === node.id ? 2.5 : 1.5}
                />
                <text
                  x={12}
                  y={20}
                  fill={border === '#252B35' ? '#83D6C5' : border}
                  fontSize="9"
                  fontFamily="JetBrains Mono, monospace"
                >
                  {node.kind}{node.is_mixed ? ' · MIXED' : ''}
                </text>
                <text
                  x={12}
                  y={36}
                  fill="#E9E4D9"
                  fontSize="11"
                  fontWeight="600"
                  fontFamily="JetBrains Mono, monospace"
                >
                  {node.id}
                </text>
                <text
                  x={12}
                  y={52}
                  fill="#9299A5"
                  fontSize="9"
                  fontFamily="JetBrains Mono, monospace"
                >
                  {node.kind === 'CASH_OUT'
                    ? `Withdrawn: ${formatMinorMoney(node.tainted_received_minor, graph.currency)}`
                    : `Held: ${formatMinorMoney(node.tainted_remaining_minor, graph.currency)}`}
                </text>
              </g>
            );
          })}
        </svg>
      </div>

      {/* Selected Node or Edge Detail */}
      {(selectedEdge || selectedNode) && (
        <div className="flex items-start gap-3 rounded-lg border border-[#252B35] bg-[#101319] p-4 text-xs">
          <Info className="mt-0.5 h-4 w-4 shrink-0 text-[#83D6C5]" />
          {selectedEdge ? (
            <div className="space-y-1 font-mono">
              <p className="text-[#E9E4D9] font-semibold">
                Edge {selectedEdge.txn_ref} ({selectedEdge.from_alias} → {selectedEdge.to_alias})
              </p>
              <p className="text-[#9299A5]">
                Recorded Transfer: {formatMinorMoney(selectedEdge.recorded_amount_minor, graph.currency)} · Attributed to Token:{' '}
                <span className="text-[#83D6C5]">{formatMinorMoney(selectedEdge.attributed_minor, graph.currency)}</span> · Type: {selectedEdge.attribution_type}
              </p>
              <p className="text-[#9299A5]">Timestamp: {selectedEdge.txn_timestamp}</p>
            </div>
          ) : selectedNode ? (
            <div className="space-y-1 font-mono">
              <p className="text-[#E9E4D9] font-semibold">
                Node {selectedNode.id} ({selectedNode.kind})
              </p>
              <p className="text-[#9299A5]">
                Attributed Received: {formatMinorMoney(selectedNode.tainted_received_minor, graph.currency)} · Remaining Held:{' '}
                <span className="text-[#83D6C5]">{formatMinorMoney(selectedNode.tainted_remaining_minor, graph.currency)}</span> · Clean Funds Mixed: {formatMinorMoney(selectedNode.clean_received_minor, graph.currency)}
              </p>
            </div>
          ) : null}
        </div>
      )}

      {/* Missing Links Callout */}
      {graph.missing_links.length > 0 && (
        <div className="rounded-lg border border-[#F5B749]/40 bg-[#101319] p-4">
          <div className="flex items-center gap-2 text-xs font-semibold text-[#F5B749]">
            <AlertTriangle className="h-4 w-4" />
            <span>Unaccounted / Missing Trace Links ({graph.missing_links.length})</span>
          </div>
          <ul className="mt-2 space-y-1 font-mono text-[11px] text-[#9299A5]">
            {graph.missing_links.map((ml, i) => (
              <li key={i}>
                {ml.txn_ref}: {ml.from_alias} → {ml.to_alias} ({formatMinorMoney(ml.recorded_amount_minor, graph.currency)}) — {ml.reason}
              </li>
            ))}
          </ul>
        </div>
      )}
    </div>
  );
}
