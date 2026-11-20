import { Link } from "react-router-dom";
import { Button } from "@/components/ui/Button";
import { EmptyState } from "@/components/ui/States";

export function NotFoundPage() {
  return (
    <EmptyState
      title="404 // SECTOR NOT FOUND"
      message="The requested coordinates do not map to any known view."
      action={
        <Link to="/">
          <Button variant="primary">Return to Mission Control</Button>
        </Link>
      }
      className="py-32"
    />
  );
}
