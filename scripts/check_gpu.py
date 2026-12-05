"""Report CUDA visibility without requiring Transformers."""
import torch
print({"torch":torch.__version__,"cuda_available":torch.cuda.is_available(),"device_count":torch.cuda.device_count(),"devices":[{"name":torch.cuda.get_device_name(i),"total_memory_bytes":torch.cuda.get_device_properties(i).total_memory} for i in range(torch.cuda.device_count())]})
