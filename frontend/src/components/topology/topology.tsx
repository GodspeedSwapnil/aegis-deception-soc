"use client";

import {
  Background, Controls, ReactFlow, ReactFlowProvider, useReactFlow, type OnNodesChange,
} from "@xyflow/react";
import { useCallback, useEffect, useMemo, useRef, useState } from "react";
import { Panel } from "../ui/panel";
import { buildEdges, buildNodes, type FlowNode, type GraphInput } from "./graph";
import { AttackerCard, Station } from "./nodes";

const nodeTypes = { attacker: AttackerCard, station: Station };
// The follow-up edge runs below the lowest node, so the bottom needs more room.
const FIT = { padding: { x: "3%", top: "3%", bottom: "11%" } } as const;

function Canvas(input: GraphInput) {
  const { attackers, events, policies, traps, pulses, selected, onSelect } = input;
  const built = useMemo(
    () => buildNodes({ attackers, events, policies, traps, pulses, selected, onSelect }),
    [attackers, events, policies, traps, pulses, selected, onSelect],
  );
  const [nodes, setNodes] = useState<FlowNode[]>(built);
  const dragged = useRef(new Set<string>());
  const box = useRef<HTMLDivElement>(null);
  const { fitView } = useReactFlow();

  // New data keeps the measured size of a node, and its position if someone moved it.
  useEffect(() => {
    setNodes((current) => {
      const known = new Map(current.map((node) => [node.id, node]));
      return built.map((node) => {
        const old = known.get(node.id);
        const position = old && dragged.current.has(node.id) ? old.position : node.position;
        return { ...old, ...node, position } as FlowNode;
      });
    });
  }, [built]);

  const onNodesChange: OnNodesChange<FlowNode> = useCallback(
    (changes) => setNodes((current) => changes.applyTo(current)),
    [],
  );

  useEffect(() => {
    const observer = new ResizeObserver(() => void fitView(FIT));
    if (box.current) observer.observe(box.current);
    return () => observer.disconnect();
  }, [fitView]);
  useEffect(() => {
    const frame = requestAnimationFrame(() => void fitView(FIT));
    return () => cancelAnimationFrame(frame);
  }, [attackers.length, fitView]);

  return (
    <div ref={box} className="h-full w-full">
      <ReactFlow
        nodes={nodes}
        edges={buildEdges(input)}
        onNodesChange={onNodesChange}
        onNodeDragStop={(_, node) => dragged.current.add(node.id)}
        nodeTypes={nodeTypes}
        forceColorMode="dark"
        fitView
        fitViewOptions={FIT}
        minZoom={0.2}
        nodesConnectable={false}
        nodesFocusable={false}
        edgesFocusable={false}
        deleteKeyCode={null}
        zoomOnScroll={false}
        preventScrolling={false}
      >
        <Background gap={28} />
        <Controls showInteractive={false} fitViewOptions={FIT} />
      </ReactFlow>
    </div>
  );
}

export function Topology(props: GraphInput) {
  return (
    <Panel title="Live deception topology" className="h-[460px] lg:h-auto">
      <div className="min-h-0 w-full flex-1">
        <ReactFlowProvider>
          <Canvas {...props} />
        </ReactFlowProvider>
      </div>
    </Panel>
  );
}
