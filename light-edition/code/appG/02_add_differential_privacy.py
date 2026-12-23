# Adding noise to protect individual records
def add_differential_privacy(data, epsilon=1.0):
    sensitivity = data.max() - data.min()
    noise = np.random.laplace(0, sensitivity/epsilon, data.shape)
    return data + noise
