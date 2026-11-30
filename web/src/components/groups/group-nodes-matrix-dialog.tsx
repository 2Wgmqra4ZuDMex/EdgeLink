import { useEffect, useState } from "react";
import { toast } from "sonner";
import { Badge } from "@/components/ui/badge";
import { Button } from "@/components/ui/button";
import { Checkbox } from "@/components/ui/checkbox";
import {
  Dialog,
  DialogContent,
  DialogDescription,
  DialogFooter,
  DialogHeader,
  DialogTitle,
} from "@/components/ui/dialog";
import {
  Empty,
  EmptyDescription,
  EmptyHeader,
  EmptyTitle,
} from "@/components/ui/empty";
import {
  Field,
  FieldDescription,
  FieldGroup,
  FieldLabel,
  FieldLegend,
  FieldSet,
} from "@/components/ui/field";
import { Skeleton } from "@/components/ui/skeleton";
import { Spinner } from "@/components/ui/spinner";
import { api } from "@/lib/api-client";
import type { Node, UserGroup } from "@/types/api";

interface GroupNodesMatrixDialogProps {
  group: UserGroup | null;
  nodes: Node[];
  onClose: () => void;
  onSaved: () => void;
}

export function GroupNodesMatrixDialog({
  group,
  nodes,
  onClose,
  onSaved,
}: GroupNodesMatrixDialogProps) {
  const [selectedIds, setSelectedIds] = useState<string[]>([]);
  const [loading, setLoading] = useState(false);
  const [saving, setSaving] = useState(false);

  useEffect(() => {
    if (!group) {
      return;
    }
    let active = true;
    setLoading(true);
    void api.groups
      .getNodes(group.id)
      .then((authorized) => {
        if (active) {
          setSelectedIds(authorized.map((n) => n.id));
        }
      })
      .catch((err) => {
        if (active) {
          toast.error(err instanceof Error ? err.message : "加载授权节点失败");
        }
      })
      .finally(() => {
        if (active) {
          setLoading(false);
        }
      });
    return () => {
      active = false;
    };
  }, [group]);

  const selectedSet = new Set(selectedIds);

  const toggleNode = (nodeId: string, checked: boolean) => {
    setSelectedIds((prev) => {
      const next = new Set(prev);
      if (checked) {
        next.add(nodeId);
      } else {
        next.delete(nodeId);
      }
      return Array.from(next);
    });
  };

  const handleSave = async () => {
    if (!group) {
      return;
    }
    setSaving(true);
    try {
      await api.groups.setNodes(group.id, selectedIds);
      toast.success(`用户组 ${group.name} 的节点授权矩阵已保存并触发同步`);
      onClose();
      onSaved();
    } catch (err) {
      toast.error(err instanceof Error ? err.message : "保存授权矩阵失败");
    } finally {
      setSaving(false);
    }
  };

  return (
    <Dialog
      open={group !== null}
      onOpenChange={(open) => {
        if (!open) {
          onClose();
        }
      }}
    >
      <DialogContent className="max-h-[85vh] overflow-y-auto sm:max-w-lg">
        <DialogHeader>
          <DialogTitle>节点授权矩阵 — {group?.name ?? ""}</DialogTitle>
          <DialogDescription>
            勾选该用户组可访问的代理节点；保存后将自动下发关联边缘节点更新。
          </DialogDescription>
        </DialogHeader>

        {loading ? (
          <div className="flex flex-col gap-3 py-2">
            <Skeleton className="h-8 w-full" />
            <Skeleton className="h-8 w-full" />
            <Skeleton className="h-8 w-full" />
          </div>
        ) : nodes.length === 0 ? (
          <Empty>
            <EmptyHeader>
              <EmptyTitle>暂无可授权节点</EmptyTitle>
              <EmptyDescription>请先在“节点管理”标签页创建至少一个代理节点。</EmptyDescription>
            </EmptyHeader>
          </Empty>
        ) : (
          <div className="flex flex-col gap-4">
            <div className="flex items-center justify-between gap-2">
              <span className="text-xs text-muted-foreground">
                已选择 {selectedIds.length} / {nodes.length} 个节点
              </span>
              <div className="flex gap-2">
                <Button
                  type="button"
                  variant="outline"
                  size="xs"
                  onClick={() => setSelectedIds(nodes.map((n) => n.id))}
                >
                  全选
                </Button>
                <Button
                  type="button"
                  variant="outline"
                  size="xs"
                  onClick={() => setSelectedIds([])}
                >
                  清空
                </Button>
              </div>
            </div>

            <FieldSet>
              <FieldLegend variant="label">可选代理节点列表</FieldLegend>
              <FieldDescription>仅选中的节点会出现在该组用户的订阅与入站鉴权中。</FieldDescription>
              <FieldGroup className="gap-3">
                {nodes.map((node) => {
                  const checked = selectedSet.has(node.id);
                  return (
                    <Field key={node.id} orientation="horizontal">
                      <Checkbox
                        id={`matrix-node-${node.id}`}
                        checked={checked}
                        onCheckedChange={(c) => toggleNode(node.id, Boolean(c))}
                      />
                      <FieldLabel
                        htmlFor={`matrix-node-${node.id}`}
                        className="flex flex-1 items-center justify-between font-normal"
                      >
                        <span className="font-medium">{node.name}</span>
                        <span className="flex items-center gap-1.5 text-xs text-muted-foreground">
                          <span className="font-mono">
                            {node.server_addr}:{node.server_port}
                          </span>
                          <Badge variant="outline">{node.rate}x</Badge>
                        </span>
                      </FieldLabel>
                    </Field>
                  );
                })}
              </FieldGroup>
            </FieldSet>
          </div>
        )}

        <DialogFooter>
          <Button type="button" variant="outline" disabled={saving} onClick={onClose}>
            取消
          </Button>
          <Button
            type="button"
            disabled={loading || saving || nodes.length === 0}
            onClick={() => void handleSave()}
          >
            {saving ? <Spinner data-icon="inline-start" /> : null}
            保存授权矩阵
          </Button>
        </DialogFooter>
      </DialogContent>
    </Dialog>
  );
}
