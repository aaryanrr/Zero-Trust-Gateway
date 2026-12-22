import { useState } from "react";
import { useAuth } from "../auth";

export function SaveBar({ dirty, busy, onPublish, onDiscard }: { dirty: boolean; busy: boolean; onPublish: (comment: string) => Promise<boolean>; onDiscard: () => void }) {
  const { can } = useAuth();
  const [comment, setComment] = useState("");
  if (!dirty) return null;
  if (!can("OPERATOR")) return <div className="savebar">You have read-only access; changes cannot be saved.</div>;
  return (
    <div className="savebar">
      <strong>Unsaved changes</strong>
      <input placeholder="What changed and why (optional, kept in the history)" value={comment} onChange={(e) => setComment(e.target.value)} />
      <button className="ghost" onClick={onDiscard} disabled={busy}>Discard</button>
      <button className="primary" disabled={busy} onClick={async () => { if (await onPublish(comment)) setComment(""); }}>Publish to gateways</button>
    </div>
  );
}
