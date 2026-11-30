import { AlertTriangleIcon } from "lucide-react";
import { Alert, AlertDescription, AlertTitle } from "@/components/ui/alert";
import { Badge } from "@/components/ui/badge";
import { Button } from "@/components/ui/button";
import {
  Dialog,
  DialogContent,
  DialogDescription,
  DialogFooter,
  DialogHeader,
  DialogTitle,
} from "@/components/ui/dialog";
import { ScrollArea } from "@/components/ui/scroll-area";
import { Skeleton } from "@/components/ui/skeleton";
import { CopyButton } from "@/components/shared/copy-button";
import type { NginxKind, NginxPreviewResponse } from "@/types/api";

interface NginxPreviewDialogProps {
  open: boolean;
  onOpenChange: (open: boolean) => void;
  preview: NginxPreviewResponse | null;
  loading?: boolean;
  error?: string | null;
  title?: string;
}

function formatKindLabel(kind: NginxKind): string {
  switch (kind) {
    case "http_site":
      return "HTTP 站点";
    case "stream_sni":
      return "443 Stream SNI";
    case "snippet":
      return "高级片段";
  }
}

export function NginxPreviewDialog({
  open,
  onOpenChange,
  preview,
  loading = false,
  error = null,
  title = "Nginx 配置渲染预览",
}: NginxPreviewDialogProps) {
  return (
    <Dialog open={open} onOpenChange={onOpenChange}>
      <DialogContent className="flex max-h-[85vh] flex-col sm:max-w-2xl">
        <DialogHeader>
          <DialogTitle>{title}</DialogTitle>
          <DialogDescription>
            由中心服务器编译器生成的最终 Nginx 配置文本（只读预览）。
          </DialogDescription>
        </DialogHeader>

        {loading ? (
          <div className="flex flex-col gap-3 py-2">
            <Skeleton className="h-6 w-48" />
            <Skeleton className="h-56 w-full" />
          </div>
        ) : error ? (
          <Alert variant="destructive">
            <AlertTriangleIcon />
            <AlertTitle>预览编译失败</AlertTitle>
            <AlertDescription>{error}</AlertDescription>
          </Alert>
        ) : preview ? (
          <div className="flex flex-col gap-3">
            <div className="flex flex-wrap items-center gap-2 text-xs">
              <Badge variant="outline" className="font-mono">
                {preview.filename}
              </Badge>
              <Badge variant="secondary">{formatKindLabel(preview.kind)}</Badge>
              <span className="truncate font-mono text-muted-foreground">
                SHA-256: {preview.sha256.slice(0, 16)}…
              </span>
            </div>
            <ScrollArea className="max-h-[55vh] rounded-lg border bg-muted/40 p-3">
              <pre className="font-mono text-xs leading-relaxed break-all whitespace-pre-wrap">
                {preview.content}
              </pre>
            </ScrollArea>
          </div>
        ) : null}

        <DialogFooter>
          <CopyButton
            value={preview?.content ?? ""}
            label="复制配置内容"
            successMessage="已复制编译后的 Nginx 配置"
          />
          <Button type="button" onClick={() => onOpenChange(false)}>
            关闭
          </Button>
        </DialogFooter>
      </DialogContent>
    </Dialog>
  );
}
