import tensorflow as tf
import numpy as np
from PIL import Image


MODEL_PATH = "../ml_model/cnn_model.h5"


def load_image(file):

    img = Image.open(file).convert("L")

    img = img.resize((256,256))

    img = np.array(img) / 255.0

    img = img.reshape(1,256,256,1)

    return img


def predict(file):

    model = tf.keras.models.load_model(MODEL_PATH)

    image = load_image(file)

    prediction = model.predict(image)

    if prediction > 0.5:

        return "malware"

    else:

        return "benign"


if __name__ == "__main__":

    result = predict("../../dataset_images/malware/sample.png")

    print("prediction:", result)