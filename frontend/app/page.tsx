import Dashboard from "@/components/dashboard";
import { SocProvider } from "@/lib/soc-data";

export default function Page() {
  return (
    <SocProvider>
      <Dashboard />
    </SocProvider>
  );
}
